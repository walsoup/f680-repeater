# Transparent Shadowsocks Gateway & Upstream MTU=1438 Fix

## 1. Router Recon Summary (ZTE ZXHN F680 V6.0)
- **Kernel & CPU:** Linux `4.1.25` SMP (`ZTE ZX279128`), dual-core `ARMv7 Processor rev 1 (v7l)` (Cortex-A9 `0xc09`), `Features: half fastmult edsp tls` (**no VFP, no NEON**).
- **ELF / ABI:** 32-bit little-endian ARM (`EM_ARM`), `uClibc 0.9.33.2` (`/lib/ld-uClibc-0.9.33.2.so`).
- **Resources:** `94480 KB` total RAM (~92.3 MB; base ZTE OS + daemons consume ~55 MB, leaving ~19–35 MB usable), `nf_conntrack_max = 5888` (observed `nf_conntrack_count = 158 / 5888` under load — never the bottleneck).
- **Networking:**
  - WAN uplink: `apcli0` (MTU `1500`, campus CGNAT `100.89.128.0/20`).
  - LAN bridge: `br0` (`192.168.12.0/24`, IP `192.168.12.1`).
- **Netfilter Targets (`/proc/net/ip_tables_targets`):** `TCPMSS`, `REDIRECT`, `DNAT`, `SNAT`, `MASQUERADE` are all compiled in.
- **Router Tools:** BusyBox v1.17.2 (`wget`, `tftp`, `awk`, `sed`, `cut`, `free`, `hexdump`, `pgrep`, `timeout`, `top`), `/bin/curl`. Missing applets include `uname`, `head`, `tail`, `printf`, `nohup`, `dmesg`, `wc`, `uptime`, `arp`, and `ash` lacks `$(( ))` arithmetic.
- **Shell quirks (Phase 13–14):** The interactive ZTE developer shell (`/bin/sh -ldev` over telnet) immediately disconnects (`Connection closed by foreign host`) on `KPID=$(pgrep kcptun-client | awk 'NR==1{print $1}')`; read process status interactively with `awk` over `/proc/[0-9]*/status` instead, or execute via `sh /tmp/<script>.sh`. ZTE `/bin/ping` from the router itself reports 100% loss to external IPs (`8.8.8.8`, `<YOUR_VPS_IP>`) even while LAN clients via MASQUERADE ping them cleanly; always measure upstream ICMP loss from the workstation (soup-pc), never from the router.

## 2. Upstream MTU=1438 Bottleneck Fix
The stock `mangle FORWARD` chain only has `TCPMSS clamp to PMTU` (which clamps to `1460` because `apcli0` has MTU `1500`). When the campus uplink drops packets larger than `1438` bytes, both forwarded LAN traffic and locally-originated `ss-redir` outbound connections stall.

Fix applied in `mangle`:
```sh
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1398
iptables -t mangle -A OUTPUT -o apcli0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1398
```
Clamping both `FORWARD` (direct LAN traffic) and `OUTPUT -o apcli0` (`ss-redir` upstream sockets) to MSS `1398` (`1438 - 40`) resolves the bottleneck without altering `apcli0` link state.

## 3. Pure-Rust `ss-redir` Binary (`src/ss_redir`)
Because the SoC lacks VFP/NEON and no C cross-compiler for `uClibc` is required, `f680-repeater/src/ss_redir` is a self-contained pure-Rust (`tokio` + `aes-gcm` + `chacha20poly1305` + `hkdf` + `sha1` + `md-5`) transparent Shadowsocks AEAD proxy built for `armv7-unknown-linux-musleabi` with `rust-lld`:
- Binary size: **607 KB (621,972 bytes)** (static, stripped, no VFP/NEON; rebuilt 2026-11-29 with the Phase 15 idle/keepalive/concurrency guards).
- Runtime RAM: **~2.9–6.0 MB RSS** (~32 KB per open socket; 6,016 KB / FDSize 512 with ~180 sockets under 2 live users). Phase 13–14 audited `handle_client` clean (`tokio::try_join!(c2s, s2c)` with proper half-close `shutdown().await`, zero hidden timeouts) — but Phase 15 proved that was not enough: with no idle timeout, no keepalive, and no concurrency cap, half-closed/abandoned sockets accumulated until they OOMed the router (see §3d). The current build reaps them via `idle_guard` + `SO_KEEPALIVE` + `MAX_CONNS = 256`.
- Uses `getsockopt(..., SOL_IP, SO_ORIGINAL_DST, ...)` to recover the original destination IPv4/port from `iptables -j REDIRECT`.
- Supports `chacha20-ietf-poly1305` (default, faster on no-VFP/no-NEON Cortex-A9) and `aes-256-gcm` with `--no-delay` (`TCP_NODELAY`) and no TCP Fast Open.
- **Connection guards (Phase 15, `src/ss_redir/src/main.rs`):** `enable_keepalive()` sets `SO_KEEPALIVE` (`TCP_KEEPIDLE=60`, `TCP_KEEPINTVL=10`, `TCP_KEEPCNT=3`) on every LAN client socket; a cancellation-safe `tokio::select!` `idle_guard` (10 s tick on monotonic `Instant`) reaps connections idle past `HALF_CLOSE_IDLE_SECS=15` once half-closed or `FULL_IDLE_SECS=180` otherwise, without ever wrapping `read_chunk`/`write_chunk` mid-frame; `MAX_CONNS = 256` caps concurrency via `Semaphore::try_acquire_owned()` in the accept loop (overflow connections are dropped, never queued); `C2S_BUF_SIZE = 8192` (down from `MAX_CHUNK` 16383) matches `knet-rs` `BIDI_BUF_SIZE` and the smux 8 KiB frame.
- **Pre-connected TCP pool:** Maintains 6 warm TCP sockets to `<YOUR_VPS_IP>:443` (max idle age 15s, `try_read` health check, immediate fresh-connect fallback) so new connections start in ~0 ms instead of stalling 1–3s on upstream SYN loss.
- **Caching DNS-over-TCP (`--dns-listen 0.0.0.0:5353 --dns-upstream 1.1.1.1:53`):** Bounded 512-entry in-memory DNS cache (TTL clamped to 60–3600s, normalized QNAME+QTYPE+QCLASS, TXID rewrite); cache misses forward via RFC 1035 DNS-over-TCP through the Shadowsocks pool with automatic retry.

## 3b. Pure-Rust `kcptun-rs` (`kcptun-client`) with Reed-Solomon 4:2 FEC + embedded-RAM patch
To eliminate 30–45% upstream campus packet loss before TCP reaches Shadowsocks, `f680-repeater/payload/kcptun-client` is built from `xsean2020/kcptun-rs` (`--no-default-features --features tokio`, without `mimalloc`/`pprof`/`qpp`) for `armv7-unknown-linux-musleabi`, plus the 4-line embedded-RAM patch below:
- **Binary size:** **1,798,924 bytes (1.8 MB)** static ARMv7 soft-float, rebuilt 2026-11-28 with upstream `opt-level = 3` (the earlier 1,361,508-byte build used `opt-level = "z"`; the saved patch no longer touches `Cargo.toml`). Still fits in `/userconfig`, unlike Go's 12.8 MB / 29 MB RSS binary.
- **Runtime RAM (patched, production):** **6,844 KB RSS / 9,332 KB HWM** (FDSize 256) with 2 live users, router free RAM rock-flat at ~19.5 MB (measured with the 1.3 MB build; re-measure after the 1.8 MB rebuild). Unpatched, the same binary spiked to 20.4–28.2 MB and was watchdog/OOM-killed every ~50 s under streaming (see §3c).
- **Current production pair (Phase 14 — do not regress to 10:6 / 512K:128K / `--keepalivetimeout 60 --ackstalltimeout 0`):**
  - Client (`F680`, in `payload/repeater_up.sh`): `/userconfig/kcptun-client -l 127.0.0.1:1443 -r <YOUR_VPS_IP>:4000 --conn 1 --smuxver 2 --mode fast2 --mtu 1350 --datashard 4 --parityshard 2 --crypt none --nocomp --keepalive 10 --keepalivetimeout 30 --ackstalltimeout 15 --closewait 30 --sndwnd 256 --rcvwnd 512 --sockbuf 524288 --smuxbuf 1048576 --streambuf 262144 --threads 2 --quiet` (stdout/stderr to `/dev/null` so log bursts never fill `tmpfs`).
  - Server (`booby`, `/etc/systemd/system/kcptun-server.service`, verified `systemctl is-active kcptun-server` = `active`): `ExecStart=/usr/bin/kcptun-server -t 127.0.0.1:443 -l :4000 -mode fast2 -mtu 1350 -sndwnd 512 -rcvwnd 512 -datashard 4 -parityshard 2 -crypt none -nocomp -smuxver 2 -smuxbuf 1048576 -streambuf 262144 -keepalive 10 -quiet`. booby is unchanged — only the F680 client moved to `--sndwnd 256 --rcvwnd 512 --threads 2 --closewait 30` (2026-11-28/29 sync).
  - FEC defaults are synced to 4:2 in `/userconfig/upstream.conf` (`KCP_DS='4'`, `KCP_PS='2'`), `payload/upstream.conf.example`, and `tools/onboard.py` (`--kcp-datashard` default `"4"`, `--kcp-parityshard` default `"2"`).

### Embedded-RAM patch (`docs/kcptun-rs-f680-lowmem.patch`)
Byte-exact `/proc/<pid>/smaps` forensics (KCP_FDS=55, SS_FDS=101, VmRSS=15,528 KB, VmHWM=19,248 KB) found three desktop-sized constants compiled into the 92 MB router binary. The full diff is archived at [`kcptun-rs-f680-lowmem.patch`](kcptun-rs-f680-lowmem.patch) (4.0 KB); the memory-relevant hunks are:
1. `kcp-rs/src/segment.rs:237`: `POOL_MAX_RETAINED_BYTES = 8 * 1024 * 1024` → `512 * 1024` (up to 8 MiB hoarded forever per KCP session → 512 KiB).
2. `kcp-rs/src/kcp.rs:297`: `SegmentPool::new(4096)` → `SegmentPool::new(256)`.
3. `knet-rs/src/lib.rs:91`: `BIDI_BUF_SIZE = 65536` → `8192` (allocated twice per connection: 128 KiB → 16 KiB per open TCP stream; smaps showed the exact old cost — 6,016 KB in 1–2 MiB mallocng slabs for ~48 open streams). The client runs `--closewait 30` (Phase 15) so single-side-EOF streams drain for 30 s instead of leaking `CLOSE_WAIT` sockets forever (`--closewait 0` never aborts them, which fed the Phase 15 zombie-socket OOM — see §3d).
4. `smux-rs/src/stream.rs:24-26`: `POOL_BUF_SIZE = 16384, POOL_MAX_BUFFERS = 8` → `POOL_BUF_SIZE = 8192, POOL_MAX_BUFFERS = 1` (up to 128 KiB cached per open stream → 8 KiB).

Confirmed innocent, do not touch: `fec.rs MAX_SHARD_SETS = 3` (~67 KiB) and smux `Stream::with_buffer` (does not preallocate `streambuf`).

Rebuild (from a kcptun-rs checkout with the patch applied):
```sh
cargo build --release --target armv7-unknown-linux-musleabi -p kcptun-client --no-default-features --features tokio
```
Verify the artifact before deploying (ZTE ZX279128 has no VFP/NEON):
```sh
file payload/kcptun-client        # ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV), statically linked, stripped
readelf -A payload/kcptun-client  # Tag_CPU_name: "7-A", soft-float ABI, zero VFP/NEON tags
sha256sum -c tools/checksums.txt  # after refreshing tools/checksums.txt for the new binary
```
- **OOM-panic & stability hardening (verified against `sendcmd -pc bbx 1`):**
  - ZTE stock kernel ships with `/proc/sys/vm/panic_on_oom = 2`, which kernel-panics and reboots the router in 2s on any OOM. `repeater_up.sh` sets `echo 0 > /proc/sys/vm/panic_on_oom` and writes `1000` to `kcptun-client`'s `oom_score_adj` so only `kcptun-client` can ever be OOM-killed (never `cspd`/Wi-Fi).
  - Both `/userconfig/kcptun-client` and `/userconfig/ss-redir` execute directly from `/userconfig/` (saving ~2 MB of `/tmp/` `tmpfs` RAM).
  - The watchdog uses `ping -c 3 -T 2 "$GW"` (fixing BusyBox's invalid `-W` flag). Phase 14 changed watchdog cadence `sleep 45` → `sleep 20`, cutting 3-strike reconnect from ~135 s to ~60 s. Phase 15 replaced the old single-process `kcptun-client` 20,000 KB RSS cap (which the zombie-socket OOM sailed under — see §3d) with a BusyBox-safe 4-rail memory watchdog (zero `$(( ))`, `awk` only): restart the ss stack in place if `kcptun-client` is dead or RSS > 18,000 KB, if `ss-redir` is dead or RSS > 12,000 KB, if combined RSS > 24,000 KB, or if router MemAvail (`MemFree+Buffers+Cached`) < 6,000 KB. `start_ss_stack()` also sets `ulimit -n 2048` so descriptor pressure can never wedge the daemons.
- `ss-redir` connects to `127.0.0.1:1443` with `--pool 0` (and also uses `--pool 0` in direct fallback to avoid CGNAT zombie-socket stalls).
- **Self-healing & graceful fallback:** `repeater_up.sh` falls back to direct `ss-redir --pool 0` if `kcptun-client` is missing or fails to bind `:1443`, and the watchdog restarts `kcptun-client` / `ss-redir` in place without tearing down `apcli0`.

## 3c. Phase 13–14 root causes: streaming drops, tcp_mem pruning & mode tuning
- **Exact root cause of mid-stream network errors:** `/tmp/f680_watchdog.log` proved unpatched `kcptun-client` repeatedly crossed the 20,000 KB RSS cap (20.4–28.2 MB) or was OOM-killed inside a single 45 s sleep interval (13:06:17 → 13:07:07 → 13:10:19 → 13:11:08 → 13:11:58 → 13:12:47). Every restart ran `killall -9 kcptun-client ss-redir`, immediately terminating all active TCP streams (`Tcp EstabResets = 13,328`, `OutRsts = 43,550`). `journalctl -u kcptun-server` on booby matched those restarts 1-to-1 (new ephemeral source ports every ~50 s, followed by `io: read/write on closed pipe` on the dead sessions). `tcpdump -ni enp1s0 'udp port 4000'` on booby confirmed zero KCP UDP fragmentation (clean 1350-byte UDP payloads = 1378 B IP < 1438 B campus Path MTU), ruling out MTU fragmentation.
- **tcp_mem exhaustion confirmed (Phase 7 suspect guilty):** Router `/proc/sys/net/ipv4/tcp_mem` is `2208 2945 4416` (4 KB pages = 8.625 MB low / 11.50 MB pressure / 17.25 MB hard cap), while Phase 7 had bumped `tcp_rmem`/`tcp_wmem` max to 2,097,152 (2 MiB per socket). `/proc/net/netstat`, `/proc/net/snmp` and `/proc/vmstat` confirmed severe pruning: `PruneCalled = 13,255`, `TCPRcvCollapsed = 16,948`, `TCPOFODrop = 9,870`, `OfoPruned = 418`, `TCPMemoryPressures = 5`, `TCPAbortOnData = 3,855`, `TCPAbortOnClose = 4,279`, UDP `RcvbufErrors = 1,046`, `allocstall = 107`, `pgscan_direct_normal = 2,161`, `pgscan_kswapd_normal = 244,390`. Fix (now in `payload/repeater_up.sh` §7c): `rmem_max`/`wmem_max` = `1048576` (1 MiB — retains headroom for KCP `--sockbuf 524288`), `tcp_rmem = "4096 65536 262144"`, `tcp_wmem = "4096 32768 262144"` (256 KiB max per socket, far under the 11.50 MB pressure threshold), `tcp_sack = 1`.
- **Throughput caps diagnosed, then tuned:** With old 10:6 + `streambuf 128K` + booby `-sndwnd 256`, single-stream throughput was hard-capped by `streambuf` (128 KiB / 0.11 s ≈ 9.5 Mbps UL; 128 KiB / 0.35 s ≈ 3.0 Mbps DL) and RS(10,6) failed 68.4% of blocks at 46.7% loss. Production therefore uses 4:2 FEC with client `--sndwnd 256 --rcvwnd 512` (server 512/512) and 256K streambuf on both ends.
- **fast3 tested and rejected for production:** `fast3` + 4:2 + 512/512 + `smuxbuf 1M / streambuf 512K` + `--keepalivetimeout 60 --ackstalltimeout 0` hit 13 Mbps DL (45× raw campus) / 12 Mbps UL, but ~13 minutes later `kcptun-client` spiked to 20,840 KB (watchdog restart) and `ss-redir` piled up to 5.9 MB (~180 sockets). Attributed to fast3's 10 ms flush interval hammering a 47%-loss link / tripping `dead_link=20`, oversized 512K streambuf allowing larger per-stream bursts during stalls, and the 60 s/0 s timeouts delaying redial up to 60 s. Production stays on `fast2` with `--keepalivetimeout 30 --ackstalltimeout 15`.
- **Multi-user Wi-Fi isolation:** Share LAN clients on 2.4 GHz `La_Fibre_dOrange_2.4G_C9F6` (Card 0, mt7603e) and keep client traffic off Card 1 (mt7615_ap, 5 GHz), which is shared with `apcli0`. This avoids contending with the upstream link and reduces `apcli0` L2 disconnect risk (one `TX_DeAuthReq reason=3` after a 5 GHz wlan4 roam/kick took ~115 s to recover under the old `sleep 45 × 3` cadence).
- **Channel drift note:** Configured `UP_CHANNEL='36'` went stale when Campus Connecte (`02:11:22:33:44:60`) moved to DFS channel 60 (40 MHz upper, −76 to −81 dBm); `repeater_up.sh`'s `scan_resolve()` (with 2 s retry) auto-detected channel 60 and reconnected — no config change needed.

## 3d. Phase 15: zombie-socket OOM — root cause & fix (current production)

- **Root cause (proven after 22h49m uptime):** `ss-redir` had no idle timeout, no keepalive, and no concurrency cap, while `kcptun-client` ran `--closewait 0` (single-side-EOF streams never abort). Half-closed/abandoned connections (`CLOSE_WAIT`/`FIN_WAIT2` plus their loopback peers) therefore accumulated for the full uptime: up to **~483 `TIME_WAIT` loopback sockets on `:1443`** were observed, with **`pgscan_direct_normal = 38,872`, `allocstall = 568`** — direct-reclaim thrash across all 92.3 MB of RAM. Neither daemon alone looked guilty, so the old single-process 20 MB `kcptun-client` watchdog never tripped while the router as a whole ran out of memory.
- **Fix (all in this repo):**
  - `src/ss_redir/src/main.rs` + rebuilt `payload/ss-redir` (607 KB): `enable_keepalive()` (`SO_KEEPALIVE`, `TCP_KEEPIDLE=60`, `TCP_KEEPINTVL=10`, `TCP_KEEPCNT=3`) on LAN client sockets; cancellation-safe `tokio::select!` `idle_guard` (10 s tick on monotonic `Instant`, `HALF_CLOSE_IDLE_SECS=15`, `FULL_IDLE_SECS=180`) that reaps half-closed/abandoned sockets without touching active long transfers or cancelling `read_chunk`/`write_chunk` mid-frame; `MAX_CONNS = 256` accept-loop cap via `Semaphore::try_acquire_owned()`; `C2S_BUF_SIZE` 16383 → 8192.
  - `payload/repeater_up.sh`: `kcptun-client --closewait 30` (drains single-side-EOF `CLOSE_WAIT` instead of leaking it); `ulimit -n 2048` in `start_ss_stack()`; 4-rail memory watchdog (kcptun dead or RSS > 18,000 KB, ss-redir dead or RSS > 12,000 KB, combined RSS > 24,000 KB, router MemAvail < 6,000 KB) replacing the blind 20 MB single-process cap.
- **Why this holds:** every leak path now has a ceiling — idle sockets die in seconds-to-minutes instead of living for the full uptime, concurrency is hard-capped at 256, per-stream buffers match the 8 KiB smux frame on both ends, and the watchdog watches the *router* (combined RSS + MemAvail), not one process.

## 4. Transparent `SHADOWSOCKS` Chain & DNS Override
`nat` table rules (loop-safe and LAN/CGNAT-safe):
```sh
iptables -t nat -N SHADOWSOCKS 2>/dev/null || true
iptables -t nat -F SHADOWSOCKS
iptables -t nat -A SHADOWSOCKS -d <SS_SERVER_IP>/32 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 0.0.0.0/8 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 10.0.0.0/8 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 100.64.0.0/10 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 127.0.0.0/8 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 169.254.0.0/16 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 172.16.0.0/12 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 192.168.0.0/16 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 224.0.0.0/4 -j RETURN
iptables -t nat -A SHADOWSOCKS -d 240.0.0.0/4 -j RETURN
iptables -t nat -A SHADOWSOCKS -p tcp -j REDIRECT --to-ports 1081
iptables -t nat -A PREROUTING -i br0 -p tcp -j SHADOWSOCKS
iptables -D FORWARD -i br0 -p udp --dport 443 -j DROP 2>/dev/null
iptables -I FORWARD 1 -i br0 -p udp --dport 443 -j DROP
```
Dropping `UDP/443` (QUIC/HTTP3) on `br0` forces browsers and mobile apps to fall back cleanly to `TCP/443`, ensuring all HTTPS traffic is proxied through `ss-redir` instead of bypassing onto the lossy campus uplink.

**DNS, IPv6 & TCP Buffers:**
- Campus DHCP sets `F680_DNS` to `100.127.255.72:53`, and raw UDP/53 suffers ~45% campus packet loss. `repeater_up.sh` flushes `F680_DNS` and redirects `br0` UDP/53 (`PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353`) into `ss-redir`'s caching DNS-over-TCP listener.
- Dead IPv6 fallback stalls on `br0` are eliminated via `net.ipv6.conf.br0.disable_ipv6=1`, `ip6tables -I OUTPUT 1 -o br0 -p icmpv6 --icmpv6-type 134 -j DROP`, and `ip6tables -I FORWARD 1 -i br0 -j REJECT`.
- Linux 4.1.25 TCP buffers are tuned in `repeater_up.sh` §7c (`rmem_max=1048576`, `wmem_max=1048576`, `tcp_rmem="4096 65536 262144"`, `tcp_wmem="4096 32768 262144"`, `tcp_sack=1`). The Phase 7 values (2 MiB max) caused `tcp_mem` pruning on this 92.3 MB router and were replaced in Phase 14 — see §3c.

## 5. Verification & Performance
- **Exit IP:** `curl https://ipinfo.io/city` -> `Alcobendas` (Madrid, ES <YOUR_VPS_IP>).
- **20/20 Reliability Gate (through `kcptun-rs` + `ss-redir`, historical Phase 12 config):** **20/20 HTTP 200** across `example.com`, `wikipedia.org`, `github.com`, `ipinfo.io/city` (`min=0.069s`, `median=0.196s`, `max=1.441s`, zero timeouts).
- **Throughput & CPU (historical, 10:6 config):** 1-stream `779,772 B/s` (~6.24 Mbps); active stream in 4-stream test `907,560 B/s` (~7.26 Mbps). `kcptun-client` CPU `5.4%–12.0%`, `ss-redir` CPU `3.2%–4.0%`, overall `80%–88%` idle, `30,096 KB` free RAM.

### Phase 13–14 before / after (single-stream `fast.com` unless noted)
| State / Configuration | Campus Loss | 1-Stream DL / UL | Latency (Unloaded / Loaded) | `kcptun-client` RSS / HWM | `ss-redir` RSS / HWM | Router Free RAM | Watchdog / Drops |
|---|---|---|---|---|---|---|---|
| Raw Campus (`198.51.100.164`) | ~46.7% | 0.29 Mbps / 74 Mbps | 118 ms / 160 ms (US) | N/A | N/A | N/A | Unusable 1-stream |
| Phase 12 Baseline (Unpatched `10:6`, `fast2`, `512K/128K`, `2M` `tcp_rmem`) | 25–47% | ~2.3–2.9 Mbps | 28 ms | 15.5 → 28.2 MB | 3.5–4.0 MB (FDSize 256) | 19.7 MB (crashed to 1.8 MB) | Kills/resets every ~50s; `PruneCalled=13,255` |
| Patched `kcptun-rs` + `256K` `tcp_rmem` (still `10:6`, `128K` streambuf, `booby -sndwnd 256`) | 46.7% | 2.9 Mbps / 9.3 Mbps | 28 ms / 142 ms (ES) | **5.9 MB / 7.5 MB** (FDSize 256) | 2.9 MB / 3.1 MB | **28.8 MB** | **Clean (0 kills)** |
| Patched + `fast3` + `4:2` + `512/512` + `1M/512K` + `--ackstalltimeout 0` | 20–47% | **13 Mbps / 12 Mbps** | **24 ms** / 453 ms (ES) | 5.8 → 20.8 MB spike at +13m; 14.5 MB HWM | 4.6 → 6.0 MB | 31.8 MB (post-test) | 1× RSS >20M restart + brief stalls |
| **Phase 14 PROD as measured: Patched (1.3 MB build) + `fast2` + `4:2` + `512/512` + `1M/256K` + `--keepalivetimeout 30 --ackstalltimeout 15` (2 Users Live)** | ~20% | High single-stream (4:2 + 512/512 + 256K) | Low Madrid ES | **6.8 MB (6,844 KB) / 9.3 MB (9,332 KB)** (FDSize 256) | 6.0 MB (6,016 KB, FDSize 512) | **19.5 MB rock-flat** (19,568 / 19,508 / 19,584 KB) | **Watchdog log clean, ZERO drops with 2 users** |
| **Phase 14 FINAL (verified): Patched 1,798,924-byte `opt-level = 3` rebuild + `fast2` + `4:2` + client `256/512` + `1M/256K` + `--threads 2 --closewait 30`** | ~20% | **10.63 Mbps DL / 24.20 Mbps UL** | 172 ms UL loaded (ES) | production RSS (see §3b) | production RSS (see §3) | stable | **Current production, see §3d** |

> Phase 14 final numbers (verified on the 1,798,924-byte `opt-level = 3` rebuild with `--sndwnd 256 --rcvwnd 512 --threads 2 --closewait 30`): **24.20 Mbps UL (172 ms UL loaded ping) / 10.63 Mbps DL**. booby unchanged throughout (server 512/512, 4:2, 1M/256K).

Phase 15 closed the last open item from this section: the old "future note" suggested `SO_KEEPALIVE` or an idle timeout only if 3+ users ever shared the router — but the 22h49m zombie-socket OOM proved 2 users were enough, so `idle_guard` + `SO_KEEPALIVE` + `MAX_CONNS = 256` + 8 KiB buffers + `--closewait 30` + the 4-rail watchdog are all production now (see §3d). booby also has a pending 7.3.0-11 kernel reboot whenever convenient (shadowsocks-libev and kcptun-server are both enabled in systemd).

## 6. Usage with `start-repeater.sh` and `--restore`
- **Interactive setup (Shadowsocks + KCPtun RS 4:2 FEC):**
  ```sh
  ./start-repeater.sh --kcp
  ```
- **Non-interactive setup:**
  ```sh
  ./start-repeater.sh --kcp --ss-server <YOUR_VPS_IP> --ss-port 443 --ss-method chacha20-ietf-poly1305
  ```
- **Restore after reboot:**
  ```sh
  ./start-repeater.sh --restore
  ```
  `onboard.py` persists `SS_ENABLE='1'`, `SS_SERVER`, `SS_SERVER_IP`, `SS_PORT`, `SS_METHOD`, `SS_DNS` in `/userconfig/upstream.conf`, the password in `/userconfig/ss_pass` (`chmod 600`), and the binaries in `/userconfig/ss-redir` and `/userconfig/kcptun-client`. `repeater_up.sh` (invoked by `restore_after_boot.sh` / `--restore`) runs both daemons directly from `/userconfig/` (saving `/tmp/` `tmpfs` RAM) and restores the `SHADOWSOCKS` chain, `UDP/443` QUIC drop, `TCPMSS 1398`, and `F680_DNS` automatically.

## 7. One-Command Rollback (Disable Shadowsocks + KCPtun in RAM)
```sh
iptables -D FORWARD -i br0 -p udp --dport 443 -j DROP 2>/dev/null; iptables -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; iptables -t nat -D PREROUTING -i br0 -p tcp -j SHADOWSOCKS 2>/dev/null; iptables -t nat -F SHADOWSOCKS 2>/dev/null; iptables -t nat -X SHADOWSOCKS 2>/dev/null; killall -9 ss-redir kcptun-client 2>/dev/null
```
