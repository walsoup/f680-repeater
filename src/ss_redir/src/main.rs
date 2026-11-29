use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::time::timeout;

const MAX_CHUNK: usize = 0x3FFF;
const TAG_LEN: usize = 16;
const SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;

const DEFAULT_POOL_SIZE: usize = 6;
const POOL_MAX_IDLE: Duration = Duration::from_secs(15);
const DNS_CACHE_MAX: usize = 512;
const MAX_CONNS: usize = 256;
const C2S_BUF_SIZE: usize = 8192;
const HALF_CLOSE_IDLE_SECS: u64 = 15;
const FULL_IDLE_SECS: u64 = 180;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl Method {
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-256-gcm" => Ok(Method::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Method::ChaCha20IetfPoly1305),
            other => Err(format!("Unsupported method: {other}")),
        }
    }
}

struct Config {
    server: String,
    server_port: u16,
    local_addr: String,
    local_port: u16,
    password: String,
    method: Method,
    no_delay: bool,
    pool_size: usize,
    dns_listen: Option<String>,
    dns_upstream: SocketAddrV4,
}

enum Cipher {
    Aes(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl Cipher {
    fn new(method: Method, subkey: &[u8; KEY_LEN]) -> Self {
        match method {
            Method::Aes256Gcm => Cipher::Aes(Aes256Gcm::new_from_slice(subkey).unwrap()),
            Method::ChaCha20IetfPoly1305 => {
                Cipher::ChaCha(ChaCha20Poly1305::new_from_slice(subkey).unwrap())
            }
        }
    }

    fn encrypt_in_place(&self, nonce: &[u8; 12], buf: &mut [u8], tag_out: &mut [u8; TAG_LEN]) {
        let tag = match self {
            Cipher::Aes(c) => c
                .encrypt_in_place_detached(AesNonce::from_slice(nonce), b"", buf)
                .unwrap(),
            Cipher::ChaCha(c) => c
                .encrypt_in_place_detached(ChaChaNonce::from_slice(nonce), b"", buf)
                .unwrap(),
        };
        tag_out.copy_from_slice(tag.as_slice());
    }

    fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), ()> {
        match self {
            Cipher::Aes(c) => c
                .decrypt_in_place_detached(AesNonce::from_slice(nonce), b"", buf, tag.into())
                .map_err(|_| ()),
            Cipher::ChaCha(c) => c
                .decrypt_in_place_detached(ChaChaNonce::from_slice(nonce), b"", buf, tag.into())
                .map_err(|_| ()),
        }
    }
}

fn evp_bytes_to_key(password: &[u8]) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    let mut pos = 0;
    let mut prev: Option<[u8; 16]> = None;
    while pos < KEY_LEN {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let digest: [u8; 16] = h.finalize().into();
        let take = (KEY_LEN - pos).min(16);
        key[pos..pos + take].copy_from_slice(&digest[..take]);
        pos += take;
        prev = Some(digest);
    }
    key
}

fn derive_subkey(master_key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN]) -> [u8; KEY_LEN] {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = [0u8; KEY_LEN];
    hk.expand(b"ss-subkey", &mut subkey).unwrap();
    subkey
}

fn inc_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

struct TcpPool {
    remote: String,
    no_delay: bool,
    pool_size: usize,
    conns: Mutex<VecDeque<(TcpStream, Instant)>>,
    notify: Notify,
}

impl TcpPool {
    fn new(remote: String, no_delay: bool, pool_size: usize) -> Arc<Self> {
        Arc::new(Self {
            remote,
            no_delay,
            pool_size,
            conns: Mutex::new(VecDeque::with_capacity(pool_size)),
            notify: Notify::new(),
        })
    }

    async fn connect_fresh(&self) -> io::Result<TcpStream> {
        let s = timeout(Duration::from_secs(10), TcpStream::connect(&self.remote))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server connect timeout"))??;
        if self.no_delay {
            let _ = s.set_nodelay(true);
        }
        Ok(s)
    }

    async fn get_stream(&self) -> io::Result<(TcpStream, bool)> {
        if self.pool_size == 0 {
            return Ok((self.connect_fresh().await?, false));
        }
        let now = Instant::now();
        let mut pooled: Option<TcpStream> = None;
        {
            let mut q = self.conns.lock().await;
            while let Some((s, ts)) = q.pop_back() {
                if now.duration_since(ts) > POOL_MAX_IDLE {
                    continue;
                }
                let mut probe = [0u8; 1];
                match s.try_read(&mut probe) {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        pooled = Some(s);
                        break;
                    }
                    _ => continue,
                }
            }
        }
        self.notify.notify_one();
        if let Some(s) = pooled {
            return Ok((s, true));
        }
        Ok((self.connect_fresh().await?, false))
    }

    async fn maintain_loop(self: Arc<Self>) {
        if self.pool_size == 0 {
            return;
        }
        loop {
            let need = {
                let mut q = self.conns.lock().await;
                let now = Instant::now();
                while let Some((_, ts)) = q.front() {
                    if now.duration_since(*ts) > POOL_MAX_IDLE {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                self.pool_size.saturating_sub(q.len())
            };

            if need > 0 {
                for _ in 0..need {
                    match timeout(Duration::from_secs(5), TcpStream::connect(&self.remote)).await {
                        Ok(Ok(s)) => {
                            if self.no_delay {
                                let _ = s.set_nodelay(true);
                            }
                            let mut q = self.conns.lock().await;
                            if q.len() < self.pool_size {
                                q.push_back((s, Instant::now()));
                            }
                        }
                        _ => {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            break;
                        }
                    }
                }
            }

            tokio::select! {
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }
}

fn enable_keepalive(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let one: libc::c_int = 1;
    let idle: libc::c_int = 60;
    let intvl: libc::c_int = 10;
    let cnt: libc::c_int = 3;
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &one as *const _ as *const libc::c_void, std::mem::size_of_val(&one) as libc::socklen_t);
        libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &idle as *const _ as *const libc::c_void, std::mem::size_of_val(&idle) as libc::socklen_t);
        libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &intvl as *const _ as *const libc::c_void, std::mem::size_of_val(&intvl) as libc::socklen_t);
        libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, &cnt as *const _ as *const libc::c_void, std::mem::size_of_val(&cnt) as libc::socklen_t);
    }
}

fn get_original_dst(stream: &TcpStream) -> io::Result<SocketAddrV4> {
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Ok(SocketAddrV4::new(ip, port))
}

async fn write_chunk<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    cipher: &Cipher,
    nonce: &mut [u8; 12],
    data: &[u8],
) -> io::Result<()> {
    let mut len_buf = (data.len() as u16).to_be_bytes();
    let mut len_tag = [0u8; TAG_LEN];
    cipher.encrypt_in_place(nonce, &mut len_buf, &mut len_tag);
    inc_nonce(nonce);

    let mut payload = data.to_vec();
    let mut payload_tag = [0u8; TAG_LEN];
    cipher.encrypt_in_place(nonce, &mut payload, &mut payload_tag);
    inc_nonce(nonce);

    let mut frame = Vec::with_capacity(2 + TAG_LEN + payload.len() + TAG_LEN);
    frame.extend_from_slice(&len_buf);
    frame.extend_from_slice(&len_tag);
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&payload_tag);
    w.write_all(&frame).await
}

async fn read_chunk<R: AsyncReadExt + Unpin>(
    r: &mut R,
    cipher: &Cipher,
    nonce: &mut [u8; 12],
    out: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut hdr = [0u8; 2 + TAG_LEN];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
        Err(e) => return Err(e),
    }
    let (len_slice, tag_slice) = hdr.split_at_mut(2);
    let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
    cipher
        .decrypt_in_place(nonce, len_slice, &tag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD length decrypt failed"))?;
    inc_nonce(nonce);

    let plen = u16::from_be_bytes([len_slice[0], len_slice[1]]) as usize & MAX_CHUNK;
    if plen == 0 {
        return Ok(0);
    }
    out.resize(plen + TAG_LEN, 0);
    r.read_exact(out).await?;
    let (p_slice, ptag_slice) = out.split_at_mut(plen);
    let ptag: [u8; TAG_LEN] = ptag_slice.try_into().unwrap();
    cipher
        .decrypt_in_place(nonce, p_slice, &ptag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD payload decrypt failed"))?;
    inc_nonce(nonce);
    out.truncate(plen);
    Ok(plen)
}

async fn open_ss_stream(
    pool: &TcpPool,
    dst: SocketAddrV4,
    master_key: [u8; KEY_LEN],
    method: Method,
) -> io::Result<(TcpStream, Cipher, [u8; 12])> {
    let ip = dst.ip().octets();
    let port = dst.port().to_be_bytes();
    let addr_hdr = [0x01u8, ip[0], ip[1], ip[2], ip[3], port[0], port[1]];

    let (mut server, was_pooled) = pool.get_stream().await?;
    let mut enc_salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut enc_salt)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("rng: {e}")))?;
    let enc_subkey = derive_subkey(&master_key, &enc_salt);
    let enc_cipher = Cipher::new(method, &enc_subkey);
    let mut enc_nonce = [0u8; 12];

    if let Err(e) = server.write_all(&enc_salt).await {
        if !was_pooled {
            return Err(e);
        }
        server = pool.connect_fresh().await?;
        enc_nonce = [0u8; 12];
        server.write_all(&enc_salt).await?;
    }
    if let Err(e) = write_chunk(&mut server, &enc_cipher, &mut enc_nonce, &addr_hdr).await {
        if !was_pooled {
            return Err(e);
        }
        server = pool.connect_fresh().await?;
        getrandom::getrandom(&mut enc_salt)
            .map_err(|err| io::Error::new(io::ErrorKind::Other, format!("rng: {err}")))?;
        let enc_subkey = derive_subkey(&master_key, &enc_salt);
        let enc_cipher = Cipher::new(method, &enc_subkey);
        let mut enc_nonce = [0u8; 12];
        server.write_all(&enc_salt).await?;
        write_chunk(&mut server, &enc_cipher, &mut enc_nonce, &addr_hdr).await?;
        return Ok((server, enc_cipher, enc_nonce));
    }

    Ok((server, enc_cipher, enc_nonce))
}

async fn handle_client(
    client: TcpStream,
    local_listen: SocketAddr,
    pool: Arc<TcpPool>,
    master_key: [u8; KEY_LEN],
    method: Method,
    no_delay: bool,
) -> io::Result<()> {
    let orig_dst = get_original_dst(&client)?;
    if SocketAddr::V4(orig_dst) == local_listen
        || (orig_dst.ip().is_loopback() && orig_dst.port() == local_listen.port())
    {
        return Ok(());
    }
    if no_delay {
        let _ = client.set_nodelay(true);
    }
    enable_keepalive(&client);

    let (server, enc_cipher, mut enc_nonce) =
        open_ss_stream(&pool, orig_dst, master_key, method).await?;

    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();

    let started = Instant::now();
    let last_active = Arc::new(AtomicU64::new(0));
    let half_closed = Arc::new(AtomicBool::new(false));

    let la_c = Arc::clone(&last_active);
    let hc_c = Arc::clone(&half_closed);
    let c2s = async move {
        let mut buf = vec![0u8; C2S_BUF_SIZE];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                hc_c.store(true, Ordering::Relaxed);
                let _ = sw.shutdown().await;
                break;
            }
            la_c.store(started.elapsed().as_secs(), Ordering::Relaxed);
            write_chunk(&mut sw, &enc_cipher, &mut enc_nonce, &buf[..n]).await?;
        }
        Ok::<(), io::Error>(())
    };

    let la_s = Arc::clone(&last_active);
    let hc_s = Arc::clone(&half_closed);
    let s2c = async move {
        let mut dec_salt = [0u8; SALT_LEN];
        match sr.read_exact(&mut dec_salt).await {
            Ok(_) => {
                la_s.store(started.elapsed().as_secs(), Ordering::Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                hc_s.store(true, Ordering::Relaxed);
                let _ = cw.shutdown().await;
                return Ok(());
            }
            Err(e) => return Err(e),
        }
        let dec_subkey = derive_subkey(&master_key, &dec_salt);
        let dec_cipher = Cipher::new(method, &dec_subkey);
        let mut dec_nonce = [0u8; 12];
        let mut out = Vec::with_capacity(MAX_CHUNK + TAG_LEN);
        loop {
            let n = read_chunk(&mut sr, &dec_cipher, &mut dec_nonce, &mut out).await?;
            if n == 0 {
                hc_s.store(true, Ordering::Relaxed);
                let _ = cw.shutdown().await;
                break;
            }
            la_s.store(started.elapsed().as_secs(), Ordering::Relaxed);
            cw.write_all(&out[..n]).await?;
        }
        Ok::<(), io::Error>(())
    };

    let la_g = Arc::clone(&last_active);
    let hc_g = Arc::clone(&half_closed);
    let idle_guard = async move {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let idle = started
                .elapsed()
                .as_secs()
                .saturating_sub(la_g.load(Ordering::Relaxed));
            let limit = if hc_g.load(Ordering::Relaxed) {
                HALF_CLOSE_IDLE_SECS
            } else {
                FULL_IDLE_SECS
            };
            if idle >= limit {
                break;
            }
        }
    };

    tokio::select! {
        _ = async { let _ = tokio::try_join!(c2s, s2c); } => {}
        _ = idle_guard => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounded in-memory DNS cache + DNS-over-TCP via Shadowsocks
// ---------------------------------------------------------------------------
type DnsKey = (Vec<u8>, u16, u16);

struct DnsEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

struct DnsCache {
    map: HashMap<DnsKey, DnsEntry>,
    order: VecDeque<DnsKey>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(DNS_CACHE_MAX),
            order: VecDeque::with_capacity(DNS_CACHE_MAX),
        }
    }

    fn get(&mut self, key: &DnsKey) -> Option<Vec<u8>> {
        let now = Instant::now();
        if let Some(entry) = self.map.get(key) {
            if now < entry.expires_at {
                return Some(entry.response.clone());
            }
        }
        self.map.remove(key);
        None
    }

    fn insert(&mut self, key: DnsKey, response: Vec<u8>, ttl_secs: u64) {
        if !self.map.contains_key(&key) {
            while self.map.len() >= DNS_CACHE_MAX {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(
            key,
            DnsEntry {
                response,
                expires_at: Instant::now() + Duration::from_secs(ttl_secs),
            },
        );
    }
}

fn parse_dns_question(pkt: &[u8]) -> Option<(DnsKey, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut i = 12;
    let mut qname = Vec::with_capacity(64);
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            qname.push(0);
            break;
        }
        if len & 0xC0 != 0 || i + len > pkt.len() {
            return None;
        }
        qname.push(len as u8);
        for &b in &pkt[i..i + len] {
            qname.push(b.to_ascii_lowercase());
        }
        i += len;
    }
    if i + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    let qclass = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]);
    Some(((qname, qtype, qclass), i + 4))
}

fn skip_dns_name(pkt: &[u8], mut i: usize) -> Option<usize> {
    while i < pkt.len() {
        let b = pkt[i];
        if b == 0 {
            return Some(i + 1);
        }
        if b & 0xC0 == 0xC0 {
            return if i + 1 < pkt.len() { Some(i + 2) } else { None };
        }
        let len = b as usize;
        i += 1 + len;
    }
    None
}

fn extract_min_ttl(resp: &[u8]) -> Option<u64> {
    if resp.len() < 12 {
        return None;
    }
    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return Some(120);
    }
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos)?;
        pos += 4;
        if pos > resp.len() {
            return Some(120);
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            break;
        }
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10 + rdlen;
        min_ttl = Some(match min_ttl {
            Some(m) => m.min(ttl),
            None => ttl,
        });
    }
    Some((min_ttl.unwrap_or(120) as u64).clamp(60, 3600))
}

async fn dns_over_tcp_once(
    pool: &TcpPool,
    upstream: SocketAddrV4,
    master_key: [u8; KEY_LEN],
    method: Method,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let (mut server, enc_cipher, mut enc_nonce) =
        open_ss_stream(pool, upstream, master_key, method).await?;

    let mut tcp_msg = Vec::with_capacity(2 + query.len());
    tcp_msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    tcp_msg.extend_from_slice(query);
    write_chunk(&mut server, &enc_cipher, &mut enc_nonce, &tcp_msg).await?;

    let mut dec_salt = [0u8; SALT_LEN];
    server.read_exact(&mut dec_salt).await?;
    let dec_subkey = derive_subkey(&master_key, &dec_salt);
    let dec_cipher = Cipher::new(method, &dec_subkey);
    let mut dec_nonce = [0u8; 12];

    let mut acc = Vec::with_capacity(512);
    let mut chunk_buf = Vec::with_capacity(512);
    loop {
        let n = read_chunk(&mut server, &dec_cipher, &mut dec_nonce, &mut chunk_buf).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "dns eof"));
        }
        acc.extend_from_slice(&chunk_buf[..n]);
        if acc.len() >= 2 {
            let msg_len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
            if acc.len() >= 2 + msg_len {
                return Ok(acc[2..2 + msg_len].to_vec());
            }
        }
    }
}

async fn run_dns_server(
    udp: Arc<UdpSocket>,
    pool: Arc<TcpPool>,
    upstream: SocketAddrV4,
    master_key: [u8; KEY_LEN],
    method: Method,
) {
    let cache = Arc::new(Mutex::new(DnsCache::new()));
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        if n < 12 {
            continue;
        }
        let query = buf[..n].to_vec();
        let parsed = parse_dns_question(&query);

        if let Some(((_, 28, _), q_end)) = parsed {
            let mut resp = query[..q_end].to_vec();
            resp[2] = 0x81 | (query[2] & 0x01);
            resp[3] = 0x80;
            resp[4] = 0;
            resp[5] = 1;
            resp[6..12].fill(0);
            let _ = udp.send_to(&resp, peer).await;
            continue;
        }

        let key_opt = parsed.map(|(k, _)| k);
        if let Some(ref key) = key_opt {
            let mut c = cache.lock().await;
            if let Some(mut resp) = c.get(key) {
                if resp.len() >= 2 {
                    resp[0] = query[0];
                    resp[1] = query[1];
                }
                let _ = udp.send_to(&resp, peer).await;
                continue;
            }
        }

        let udp_tx = Arc::clone(&udp);
        let pool_c = Arc::clone(&pool);
        let cache_c = Arc::clone(&cache);
        tokio::spawn(async move {
            let mut resp_opt = None;
            for _ in 0..2 {
                match timeout(
                    Duration::from_millis(2000),
                    dns_over_tcp_once(&pool_c, upstream, master_key, method, &query),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        resp_opt = Some(resp);
                        break;
                    }
                    _ => continue,
                }
            }
            if let Some(resp) = resp_opt {
                if let Some(key) = key_opt {
                    if let Some(ttl) = extract_min_ttl(&resp) {
                        let mut c = cache_c.lock().await;
                        c.insert(key, resp.clone(), ttl);
                    }
                }
                let _ = udp_tx.send_to(&resp, peer).await;
            }
        });
    }
}

fn parse_simple_json_str(content: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let idx = content.find(&pat)?;
    let rest = &content[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if let Some(s) = after.strip_prefix('"') {
        let end = s.find('"')?;
        Some(s[..end].to_string())
    } else {
        let end = after
            .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
            .unwrap_or(after.len());
        Some(after[..end].to_string())
    }
}

fn parse_args() -> Result<Config, String> {
    let args: Vec<String> = env::args().collect();
    let mut server = String::new();
    let mut server_port: u16 = 443;
    let mut local_addr = "0.0.0.0".to_string();
    let mut local_port: u16 = 1081;
    let mut password = String::new();
    let mut method_str = "chacha20-ietf-poly1305".to_string();
    let mut no_delay = false;
    let mut pool_size: usize = DEFAULT_POOL_SIZE;
    let mut dns_listen: Option<String> = None;
    let mut dns_upstream: SocketAddrV4 = "1.1.1.1:53".parse().unwrap();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-c" => {
                i += 1;
                let path = args.get(i).ok_or("missing -c value")?;
                let txt = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
                if let Some(v) = parse_simple_json_str(&txt, "server") {
                    server = v;
                }
                if let Some(v) = parse_simple_json_str(&txt, "server_port") {
                    server_port = v.parse().map_err(|_| "bad server_port")?;
                }
                if let Some(v) = parse_simple_json_str(&txt, "local_address") {
                    local_addr = v;
                }
                if let Some(v) = parse_simple_json_str(&txt, "local_port") {
                    local_port = v.parse().map_err(|_| "bad local_port")?;
                }
                if let Some(v) = parse_simple_json_str(&txt, "password") {
                    password = v;
                }
                if let Some(v) = parse_simple_json_str(&txt, "method") {
                    method_str = v;
                }
            }
            "-s" => {
                i += 1;
                server = args.get(i).ok_or("missing -s")?.clone();
            }
            "-p" => {
                i += 1;
                server_port = args.get(i).ok_or("missing -p")?.parse().map_err(|_| "bad -p")?;
            }
            "-b" => {
                i += 1;
                local_addr = args.get(i).ok_or("missing -b")?.clone();
            }
            "-l" => {
                i += 1;
                local_port = args.get(i).ok_or("missing -l")?.parse().map_err(|_| "bad -l")?;
            }
            "-k" => {
                i += 1;
                password = args.get(i).ok_or("missing -k")?.clone();
            }
            "-m" => {
                i += 1;
                method_str = args.get(i).ok_or("missing -m")?.clone();
            }
            "--dns-listen" => {
                i += 1;
                dns_listen = Some(args.get(i).ok_or("missing --dns-listen")?.clone());
            }
            "--dns-upstream" => {
                i += 1;
                let s = args.get(i).ok_or("missing --dns-upstream")?;
                let full = if s.contains(':') {
                    s.clone()
                } else {
                    format!("{s}:53")
                };
                dns_upstream = full.parse().map_err(|_| "bad --dns-upstream (expected ip[:port])")?;
            }
            "--pool" => {
                i += 1;
                pool_size = args.get(i).ok_or("missing --pool")?.parse().map_err(|_| "bad --pool")?;
            }
            "--no-delay" => {
                no_delay = true;
            }
            "-u" | "-v" => {}
            "-h" | "--help" => {
                return Err("Usage: ss-redir [-c config.json] [-s server -p port -b bind -l local_port -k password -m method] [--pool N] [--dns-listen ip:port] [--dns-upstream ip:port] [--no-delay]".into());
            }
            other => return Err(format!("Unknown arg: {other}")),
        }
        i += 1;
    }

    if server.is_empty() || password.is_empty() {
        return Err("server and password are required".into());
    }

    Ok(Config {
        server,
        server_port,
        local_addr,
        local_port,
        password,
        method: Method::from_str(&method_str)?,
        no_delay,
        pool_size,
        dns_listen,
        dns_upstream,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let listen_str = format!("{}:{}", cfg.local_addr, cfg.local_port);
        let listener = TcpListener::bind(&listen_str).await?;
        let local_listen = listener.local_addr()?;
        let remote_addr = format!("{}:{}", cfg.server, cfg.server_port);
        let master_key = evp_bytes_to_key(cfg.password.as_bytes());
        let method = cfg.method;
        let no_delay = cfg.no_delay;

        let pool = TcpPool::new(remote_addr.clone(), no_delay, cfg.pool_size);
        if cfg.pool_size > 0 {
            tokio::spawn(Arc::clone(&pool).maintain_loop());
        }

        if let Some(ref dns_addr) = cfg.dns_listen {
            let udp = Arc::new(UdpSocket::bind(dns_addr).await?);
            let pool_d = Arc::clone(&pool);
            let upstream = cfg.dns_upstream;
            tokio::spawn(async move {
                run_dns_server(udp, pool_d, upstream, master_key, method).await;
            });
            eprintln!("ss-redir dns cache listening on {} -> {} (tcp)", dns_addr, cfg.dns_upstream);
        }

        eprintln!(
            "ss-redir listening on {} -> {} (method={}, no_delay={}, pool={})",
            local_listen,
            remote_addr,
            match method {
                Method::Aes256Gcm => "aes-256-gcm",
                Method::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            },
            no_delay,
            cfg.pool_size
        );

        let conn_sem = Arc::new(Semaphore::new(MAX_CONNS));
        loop {
            match listener.accept().await {
                Ok((stream, _peer)) => {
                    let permit = match Arc::clone(&conn_sem).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            drop(stream);
                            continue;
                        }
                    };
                    let pool_c = Arc::clone(&pool);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_client(
                            stream,
                            local_listen,
                            pool_c,
                            master_key,
                            method,
                            no_delay,
                        )
                        .await;
                    });
                }
                Err(e) => {
                    eprintln!("accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    })
}
