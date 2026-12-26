#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verified-tail boot persistence installer for the ZTE ZXHN F680.

Installs /etc/rcS.d/S99autorun in the JFFS2 tail outside the U-Boot-signed
image prefix, using bank 1 as the temporary staging bank to restore the one
verified eraseblock that JFFS2 touches while creating the hook. See
docs/BOOT_PERSISTENCE_RE.md for the reverse-engineering details and
docs/BOOT_PERSISTENCE.md for the user-facing summary.

License: GNU Affero General Public License v3.0 (AGPL-3.0), same as
tools/onboard.py.
"""
import getpass
import http.server
import re
import secrets
import socketserver
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

TOOLS_DIR = Path(__file__).resolve().parent
ROOT = TOOLS_DIR.parent
PAYLOAD = ROOT / "payload"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from onboard import (  # noqa: E402
    Telnet,
    find_port,
    local_ip,
    parse_df_free_kb,
    parse_ls_size,
    tcp_ok,
)
from zte_factorymode import (  # noqa: E402
    DEFAULT_PASSWORDS,
    DEFAULT_USERS,
    unlock_factory_telnet,
)

BLOCK_SIZE = 0x20000
BANK0_BASE = 0x1a00000
BANK1_BASE = 0x4200000
ROOTFS_IN_MTD7_OFF = 0x20000
ROOTFS_SIZE = 0x27e0000
BANK0_VERSION = "ZTEGF680606MA"
BANK0_DATE = "20220414200429"
BANK0_PAYLOAD_LEN = 0x14ffdc0
BANK0_ENTRY_LEN = 0x1500000
BANK1_VERSION = "ZTEGF680604MA"
BANK1_DATE = "20210419222432"
BANK1_PAYLOAD_LEN = 0x143fdc0
BANK1_ENTRY_LEN = 0x1440000

HOOK_PATH = "/etc/rcS.d/S99autorun"
FILLER_PATH = "/etc/rcS.d/.fill"
FILLER_SIZE = 300 * 1024
HEADER_MAGIC = b"\x99\x99\x99\x99\x44\x44\x44\x44\x55\x55\x55\x55\xaa\xaa\xaa\xaa"


class PersistAbort(RuntimeError):
    """A safe-to-abort persistence install error (printed by the caller)."""


# ---------------------------------------------------------------------------
# Pure parsing / validation helpers (unit-tested in tools/test_persist.py)
# ---------------------------------------------------------------------------
def strip_telnet_junk(text: str) -> str:
    """Remove leftover trailing prompt/echo-marker lines from tn.cmd output."""
    kept = []
    for line in text.replace("\r", "").split("\n"):
        s = line.strip()
        if re.match(r"^(?:(?:~|/[\w/.-]*|\b)?\s*[#$]\s*)?echo __END_[A-Z]{10}__$", s):
            continue
        if re.match(r"^__END_[A-Z]{10}__$", s):
            continue
        if re.match(r"^(?:~|/[\w/.-]*|\b)?\s*[#$]$", s):
            continue
        kept.append(line)
    return "\n".join(kept).strip("\n")


def parse_cmdline_bank(cmdline: str) -> Optional[Dict[str, int]]:
    """Parse the trailing U-Boot versioninfo tokens from /proc/cmdline.

    Example: '... U-Boot V6.0.20P10N1 20220414200429 0x1a00000 0x0 0x8f 0x83'
    Scans lines so trailing telnet prompt/marker noise does not confuse it.
    """
    for line in cmdline.replace("\r", "").splitlines():
        tokens = line.strip().split()
        if len(tokens) < 4:
            continue
        try:
            base = int(tokens[-4], 0)
            index = int(tokens[-3], 0)
            state0 = int(tokens[-2], 0)
            state1 = int(tokens[-1], 0)
        except ValueError:
            continue
        if base >= 0x100000 and index in (0, 1) and state0 <= 0xff and state1 <= 0xff:
            return {"base": base, "index": index, "state0": state0, "state1": state1}
    return None


def parse_soft_version(output: str) -> str:
    m = re.search(r"ZTEG[0-9A-Z]+", output)
    return m.group(0) if m else ""


def parse_bank_header(block: bytes) -> Optional[Dict[str, object]]:
    """Validate a 128 KiB bank header block and return its signed-image fields."""
    if len(block) < BLOCK_SIZE:
        return None
    if block[0:16] != HEADER_MAGIC:
        return None
    if int.from_bytes(block[0x10:0x14], "little") != 0x100:
        return None
    header_off = 0x114
    header = block[header_off:header_off + 0xcc]
    if len(header) != 0xcc:
        return None
    stored_header_crc = int.from_bytes(
        block[header_off + 0xcc:header_off + 0xcc + 4], "little")
    if (zlib.crc32(header) & 0xffffffff) != stored_header_crc:
        return None
    payload_len = int.from_bytes(header[0x34:0x38], "little")
    payload_crc = int.from_bytes(header[0x3c:0x40], "little")
    entry_len = ((0x100 + payload_len + 0x140 + 0x0f) // 0x10) * 0x10
    head = block[:0x240]
    mver = re.search(rb"ZTEG[0-9A-Z]{6,}", head)
    mdate = re.search(rb"20\d{12}", head)
    return {
        "header_crc": stored_header_crc,
        "payload_len": payload_len,
        "payload_crc": payload_crc,
        "entry_len": entry_len,
        "version": mver.group(0).decode("ascii", "ignore") if mver else "",
        "date": mdate.group(0).decode("ascii", "ignore") if mdate else "",
    }


def bank_payload_crc(header_block: bytes, rootfs_prefix: bytes, payload_len: int) -> int:
    """CRC32 of the signed payload: header block tail + rootfs prefix."""
    tail_len = BLOCK_SIZE - 0x240
    if len(header_block) < BLOCK_SIZE:
        raise ValueError("header block too short")
    prefix_needed = payload_len - tail_len
    if prefix_needed < 0 or len(rootfs_prefix) < prefix_needed:
        raise ValueError("rootfs backup too short for payload CRC")
    crc = zlib.crc32(header_block[0x240:BLOCK_SIZE])
    crc = zlib.crc32(rootfs_prefix[:prefix_needed], crc)
    return crc & 0xffffffff


def validate_rootfs_tail_layout(rootfs: bytes, verified_blocks: int) -> None:
    """Require the stock layout: used verified prefix, all-0xff unverified tail."""
    if len(rootfs) % BLOCK_SIZE != 0:
        raise ValueError("rootfs size is not a multiple of the eraseblock size")
    total_blocks = len(rootfs) // BLOCK_SIZE
    if verified_blocks <= 0 or verified_blocks >= total_blocks:
        raise ValueError("invalid verified prefix block count")
    blank = b"\xff" * BLOCK_SIZE
    for idx in range(verified_blocks):
        if rootfs[idx * BLOCK_SIZE:(idx + 1) * BLOCK_SIZE] == blank:
            raise ValueError(
                f"free eraseblock inside verified prefix at 0x{idx * BLOCK_SIZE:x}")
    for idx in range(verified_blocks, total_blocks):
        if rootfs[idx * BLOCK_SIZE:(idx + 1) * BLOCK_SIZE] != blank:
            raise ValueError(
                f"expected free eraseblock in unverified tail at 0x{idx * BLOCK_SIZE:x}")


def find_changed_blocks(original_prefix: bytes, current_prefix: bytes) -> List[int]:
    """Return indices of eraseblocks that differ between two equal-size prefixes."""
    if len(original_prefix) != len(current_prefix):
        raise ValueError("prefix length mismatch")
    if len(original_prefix) % BLOCK_SIZE != 0:
        raise ValueError("prefix length is not eraseblock aligned")
    changed: List[int] = []
    for idx in range(len(original_prefix) // BLOCK_SIZE):
        a = original_prefix[idx * BLOCK_SIZE:(idx + 1) * BLOCK_SIZE]
        b = current_prefix[idx * BLOCK_SIZE:(idx + 1) * BLOCK_SIZE]
        if a != b:
            changed.append(idx)
    return changed


# ---------------------------------------------------------------------------
# Local HTTP server: GET one-shot routes + PUT uploads from router curl
# ---------------------------------------------------------------------------
class PersistHandler(http.server.BaseHTTPRequestHandler):
    routes: Dict[str, bytes] = {}
    one_shot: Set[str] = set()
    uploads: Dict[str, bytes] = {}
    upload_events: Dict[str, threading.Event] = {}

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        data = self.routes.get(path)
        if data is None:
            self.send_error(404)
            return
        if path in self.one_shot:
            self.routes.pop(path, None)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def do_PUT(self) -> None:
        path = self.path.split("?")[0]
        if not path.startswith("/upload/"):
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            self.send_error(400)
            return
        data = self.rfile.read(length) if length > 0 else b""
        token = path[len("/upload/"):]
        self.uploads[token] = data
        event = self.upload_events.get(token)
        if event is not None:
            event.set()
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        try:
            self.wfile.write(b"OK")
        except OSError:
            pass

    def log_message(self, *args) -> None:
        pass


class _PersistServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_persist_server(port: int, routes: Dict[str, bytes], one_shot: Set[str],
                         uploads: Dict[str, bytes],
                         upload_events: Dict[str, threading.Event]):
    PersistHandler.routes = routes
    PersistHandler.one_shot = one_shot
    PersistHandler.uploads = uploads
    PersistHandler.upload_events = upload_events
    httpd = _PersistServer(("0.0.0.0", port), PersistHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


# ---------------------------------------------------------------------------
# Router I/O helpers
# ---------------------------------------------------------------------------
def persist_send_bytes(tn: Telnet, remote_path: str, data: bytes,
                       base_fn: Callable[[], str], routes: Dict[str, bytes],
                       one_shot: Set[str], mode: Optional[str] = None,
                       label: str = "", retries: int = 4) -> None:
    """Serve bytes from the laptop and download them to the router with wget."""
    last = ""
    for _attempt in range(retries):
        token = secrets.token_hex(8)
        route = f"/f/{token}"
        routes[route] = data
        one_shot.add(route)
        base = base_fn()
        cmd = (f"rm -f {remote_path}; /usr/bin/wget -q -O {remote_path} {base}{route}; "
               f"echo __WG_RC=$?__; ls -l {remote_path} 2>/dev/null")
        out = tn.cmd(cmd, timeout=60)
        size = parse_ls_size(out, remote_path) if "__WG_RC=0__" in out else None
        if size == len(data):
            if mode:
                chmod_out = tn.cmd(
                    f"chmod {mode} {remote_path} && ls -l {remote_path}", timeout=10)
                if parse_ls_size(chmod_out, remote_path) == len(data):
                    return
            else:
                return
        routes.pop(route, None)
        last = out.strip()[-200:]
        time.sleep(1)
    raise PersistAbort(f"Failed to transfer {label or remote_path} to router ({last})")


def persist_read_remote(tn: Telnet, dev: str, offset: int, length: int,
                        base_fn: Callable[[], str], routes: Dict[str, bytes],
                        one_shot: Set[str], uploads: Dict[str, bytes],
                        upload_events: Dict[str, threading.Event],
                        chunk_size: int = 0x400000, label: str = "",
                        retries: int = 3) -> bytes:
    """Read raw bytes from an MTD char device on the router via curl uploads."""
    result = bytearray()
    pos = offset
    remaining = length
    while remaining > 0:
        n = min(chunk_size, remaining)
        chunk: Optional[bytes] = None
        last = ""
        for _attempt in range(retries):
            token = secrets.token_hex(8)
            event = threading.Event()
            upload_events[token] = event
            tmp = f"/var/tmp/pread_{token}.bin"
            base = base_fn()
            cmd = (f"/sbin/mtd_debug read {dev} 0x{pos:x} 0x{n:x} {tmp} >/dev/null 2>&1 && "
                   f"/bin/curl -s -m 120 -T {tmp} {base}/upload/{token}; "
                   f"echo __UP_RC=$?__; ls -l {tmp} 2>/dev/null; rm -f {tmp}")
            try:
                out = tn.cmd(cmd, timeout=150)
            except Exception as exc:  # network blip: retry
                out = f"__EXC__ {exc}"
            size = parse_ls_size(out, tmp) if "__UP_RC=0__" in out else None
            if size == n and event.wait(10):
                chunk = uploads.pop(token, None)
            uploads.pop(token, None)
            upload_events.pop(token, None)
            if chunk is not None and len(chunk) == n:
                break
            last = out.strip()[-200:]
            time.sleep(1)
        if chunk is None or len(chunk) != n:
            raise PersistAbort(
                f"Failed to read {label or dev} at 0x{pos:x} (+0x{n:x}) from router: {last}")
        result.extend(chunk)
        pos += n
        remaining -= n
    return bytes(result)


def persist_wait_ports(ip: str, timeout: float = 180.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if tcp_ok(ip, 80, 1.0) and tcp_ok(ip, 23, 1.0):
            time.sleep(2.0)
            return True
        time.sleep(2.0)
    return False


def persist_read_boot_image_num(tn: Telnet) -> Optional[int]:
    out = tn.cmd(
        "/sbin/mtd_debug read /dev/mtd2 0 0x200 /var/tmp/m2.bin >/dev/null 2>&1; "
        "grep -a -o 'BootImageNum=0x[0-9a-fA-F]*' /var/tmp/m2.bin; "
        "rm -f /var/tmp/m2.bin", timeout=15)
    m = re.search(r"BootImageNum=0x([0-9a-fA-F]+)", out)
    return int(m.group(1), 16) if m else None


def persist_connect_shell(ip: str, args, serial: str, diag, creds_cache_file: Path,
                          allow_prompt: bool = True, use_cache: bool = True) -> Telnet:
    """Connect to the router root telnet shell, unlocking FactoryMode if needed."""

    def try_login(user: str, password: str) -> Optional[Telnet]:
        try:
            t = Telnet(ip, timeout=5.0)
            t.login(user, password)
            return t
        except Exception:
            return None

    if use_cache and tcp_ok(ip, 23, 2.0) and creds_cache_file.is_file():
        try:
            parts = creds_cache_file.read_text().strip().split()
        except Exception:
            parts = []
        if len(parts) >= 2:
            t = try_login(parts[0], parts[1])
            if t is not None:
                print("[+] Logged in with cached credentials.")
                return t

    passwords = ([args.factory_pass] if getattr(args, "factory_pass", None)
                 else list(DEFAULT_PASSWORDS))
    if serial and serial not in passwords:
        passwords.append(serial)

    attempts = 4
    for attempt in range(attempts):
        if tcp_ok(ip, 80, 2.0) and tcp_ok(ip, 23, 2.0):
            creds = unlock_factory_telnet(
                ip, 80, users=list(DEFAULT_USERS), passwords=list(passwords), verbose=False)
            if creds:
                user, pw = creds
                print(f"[+] Root telnet unlocked (user {user}).")
                try:
                    creds_cache_file.write_text(f"{user} {pw}\n")
                    creds_cache_file.chmod(0o600)
                except Exception:
                    pass
                t = try_login(user, pw)
                if t is not None:
                    return t
        if attempt < attempts - 1:
            time.sleep(6)

    if allow_prompt and not getattr(args, "factory_pass", None):
        try:
            pw_in = getpass.getpass(
                "GPON serial (ZTEG...) or factory password for telnet re-unlock "
                "(Enter to skip): ").strip()
        except (EOFError, KeyboardInterrupt):
            pw_in = ""
        if pw_in:
            if diag is not None:
                diag.add_secret(pw_in)
            candidates = [pw_in]
            if pw_in.upper() != pw_in:
                candidates.append(pw_in.upper())
            creds = unlock_factory_telnet(
                ip, 80, users=list(DEFAULT_USERS), passwords=candidates, verbose=False)
            if creds:
                user, pw = creds
                print(f"[+] Root telnet unlocked (user {user}).")
                try:
                    creds_cache_file.write_text(f"{user} {pw}\n")
                    creds_cache_file.chmod(0o600)
                except Exception:
                    pass
                t = try_login(user, pw)
                if t is not None:
                    return t

    raise PersistAbort(
        "Could not unlock the router root telnet shell (FactoryMode may be in its "
        "2-5 minute cooldown). Wait a few minutes and retry the same command.")


def persist_reboot_and_connect(old_tn: Telnet, ip: str, args, serial: str, diag,
                               creds_cache_file: Path, expect_index: int,
                               expect_base: int, expect_version: str,
                               label: str) -> Telnet:
    """Reboot the router and return a root shell on the expected bank/firmware."""
    try:
        old_tn.drain()
        old_tn.send("sync; reboot")
    except Exception:
        pass
    time.sleep(1.0)
    try:
        old_tn.close()
    except Exception:
        pass

    # Wait for the router to actually go down first (ports may stay up briefly).
    down_deadline = time.time() + 25.0
    went_down = False
    while time.time() < down_deadline:
        if not tcp_ok(ip, 80, 0.5) and not tcp_ok(ip, 23, 0.5):
            went_down = True
            break
        time.sleep(1.0)
    if not went_down:
        raise PersistAbort(
            f"Router did not go down after reboot request ({label}); not continuing blindly.")

    print(f"[*] Waiting for router to reboot into {label} ...")
    if not persist_wait_ports(ip, timeout=180.0):
        raise PersistAbort(f"Router did not come back on {ip} after reboot ({label}).")

    tn = persist_connect_shell(ip, args, serial, diag, creds_cache_file,
                               allow_prompt=True, use_cache=False)
    cmdline = tn.cmd("cat /proc/cmdline", timeout=10)
    bank = parse_cmdline_bank(cmdline)
    soft = parse_soft_version(tn.cmd("cat /proc/csp/softVersion 2>/dev/null", timeout=10))
    if (not bank or bank["index"] != expect_index or bank["base"] != expect_base
            or soft != expect_version):
        try:
            tn.close()
        except Exception:
            pass
        got_base = f"0x{bank['base']:x}" if bank else "?"
        got_idx = str(bank["index"]) if bank else "?"
        raise PersistAbort(
            f"Unexpected firmware after reboot ({label}): got base={got_base} "
            f"index={got_idx} softVersion={soft or '?'}; expected base=0x{expect_base:x} "
            f"index={expect_index} softVersion={expect_version}.")
    print(f"[+] Router is up on bank {expect_index} ({expect_version}).")
    return tn


def _verify_repeater(tn: Telnet) -> str:
    return tn.cmd(
        "sh /userconfig/verify_repeater.sh; echo __VERIFY_RC=$?__; "
        "cat /userconfig/verify_repeater.out", timeout=45)


def _repeater_verify_ok(vf_out: str) -> bool:
    return ("__VERIFY_RC=0__" in vf_out and "STATUS: OK" in vf_out
            and "STATUS: FAILED" not in vf_out)


def _read_remote_text(tn: Telnet, remote_path: str) -> str:
    """Read a small text file between markers (avoids clean_cmd_output eating a leading '#')."""
    out = tn.cmd(
        f"echo __FILE_BEGIN__; cat {remote_path} 2>/dev/null; echo __FILE_END__", timeout=10)
    out = strip_telnet_junk(out)
    m = re.search(r"__FILE_BEGIN__\n?(.*?)\n?__FILE_END__", out, re.S)
    return m.group(1) if m else ""


def _hook_content_ok(hook_text: str, expected: bytes) -> bool:
    return hook_text.replace("\r", "").strip() == expected.decode("utf-8").replace("\r", "").strip()


# ---------------------------------------------------------------------------
# Main persistence flow
# ---------------------------------------------------------------------------
def run_persist_flow(ip: str, args, diag, serial: str, require_onboarded: bool = True) -> None:
    """Install and verify verified-tail boot persistence; raises PersistAbort on failure."""
    routes: Dict[str, bytes] = {}
    one_shot: Set[str] = set()
    uploads: Dict[str, bytes] = {}
    upload_events: Dict[str, threading.Event] = {}
    port = find_port(8124)
    httpd = start_persist_server(port, routes, one_shot, uploads, upload_events)
    creds_cache_file = Path(tempfile.gettempdir()) / "f680_telnet_creds.txt"

    def base_url() -> str:
        host_ip = local_ip(ip)
        if not host_ip or host_ip.startswith("127."):
            raise PersistAbort(
                "This computer has no LAN route to the F680; connect to its Wi-Fi/LAN and retry.")
        return f"http://{host_ip}:{port}"

    tn: Optional[Telnet] = None
    backup_path: Optional[Path] = None
    try:
        print()
        print("[*] Boot persistence install (--persist)")
        print("    Installs the rcS hook in the unverified JFFS2 tail using two automatic reboots.")
        print("[*] Connecting to router shell ...")
        tn = persist_connect_shell(ip, args, serial, diag, creds_cache_file,
                                   allow_prompt=True, use_cache=True)

        # ---- Phase 0: read-only preconditions ----
        cmdline = tn.cmd("cat /proc/cmdline", timeout=10)
        bank = parse_cmdline_bank(cmdline)
        soft = parse_soft_version(tn.cmd("cat /proc/csp/softVersion 2>/dev/null", timeout=10))
        if (not bank or bank["index"] != 0 or bank["base"] != BANK0_BASE
                or soft != BANK0_VERSION):
            got = (f"base=0x{bank['base']:x} index={bank['index']} soft={soft}"
                   if bank else f"cmdline unparsed soft={soft}")
            raise PersistAbort(
                f"--persist requires active bank 0 ({BANK0_VERSION}, base 0x{BANK0_BASE:x}, "
                f"index 0); got {got}. If you are on bank 1, restore/switch back to bank 0 first.")

        chk = tn.cmd(
            "[ -x /sbin/mtd_debug ] && [ -x /bin/curl ] && [ -x /bin/upgradetest ] && "
            "[ -x /usr/bin/wget ] && echo __PERSIST_TOOLS_OK__", timeout=10)
        if "__PERSIST_TOOLS_OK__" not in chk:
            raise PersistAbort("Router is missing a required tool (mtd_debug, curl, upgradetest, wget).")

        if require_onboarded:
            chk = tn.cmd(
                "[ -f /userconfig/repeater_up.sh ] && [ -f /userconfig/upstream.conf ] && "
                "[ -f /userconfig/verify_repeater.sh ] && echo __PERSIST_FILES_OK__", timeout=10)
            if "__PERSIST_FILES_OK__" not in chk:
                raise PersistAbort(
                    "Router is not onboarded yet (missing /userconfig payload). "
                    "Run ./start-repeater.sh normally first, or rerun --persist after onboarding.")

        expected_hook = (PAYLOAD / "autorun.sh").read_bytes()
        hook_out = tn.cmd(
            "if [ -f /etc/rcS.d/S99autorun ]; then ls -l /etc/rcS.d/S99autorun; "
            "echo __HOOK_PRESENT__; else echo __HOOK_MISSING__; fi", timeout=10)
        if "__HOOK_PRESENT__" in hook_out:
            hsize = parse_ls_size(hook_out, HOOK_PATH)
            hook_text = _read_remote_text(tn, HOOK_PATH)
            if hsize != len(expected_hook) or not _hook_content_ok(hook_text, expected_hook):
                raise PersistAbort(
                    f"{HOOK_PATH} already exists with unexpected content/size; refusing to overwrite.")
            if not require_onboarded:
                print("[+] Boot persistence hook is already installed.")
                return
            vf_out = _verify_repeater(tn)
            if _repeater_verify_ok(vf_out):
                print("[+] Boot persistence is already installed and the repeater is healthy; nothing to do.")
                return
            raise PersistAbort(
                "Boot persistence is already installed, but verify_repeater.sh is not OK. "
                "Run ./start-repeater.sh --restore to bring the repeater back up.")

        if require_onboarded:
            print("[*] Verifying current repeater health before touching flash ...")
            vf_out = _verify_repeater(tn)
            if not _repeater_verify_ok(vf_out):
                raise PersistAbort(
                    "Current repeater is not healthy (verify_repeater.sh failed). "
                    "Run ./start-repeater.sh --restore first.")

        free_root = parse_df_free_kb(tn.cmd("df -k /", timeout=10), "/")
        free_var = parse_df_free_kb(tn.cmd("df -k /var", timeout=10), "/var")
        if free_root is not None and free_root < 2048:
            raise PersistAbort(f"Not enough free space on rootfs ({free_root} KB free, need >= 2048 KB).")
        if free_var is not None and free_var < 8192:
            raise PersistAbort(f"Not enough free space on /var tmpfs ({free_var} KB free, need >= 8192 KB).")

        def read_sysfs_hex(path: str) -> int:
            out = tn.cmd(f"cat {path} 2>/dev/null", timeout=10)
            m = re.search(r"(0x[0-9a-fA-F]+|\d+)", out)
            if not m:
                raise PersistAbort(f"Could not read {path} from router.")
            token = m.group(1)
            return int(token, 16) if token.lower().startswith("0x") else int(token, 10)

        mtd7_off = read_sysfs_hex("/sys/class/mtd/mtd7/offset")
        mtd10_off = read_sysfs_hex("/sys/class/mtd/mtd10/offset")
        mtd10_size = read_sysfs_hex("/sys/class/mtd/mtd10/size")
        if (mtd7_off != BANK0_BASE or mtd10_off - mtd7_off != ROOTFS_IN_MTD7_OFF
                or mtd10_size != ROOTFS_SIZE):
            raise PersistAbort(
                f"Unsupported MTD layout (mtd7=0x{mtd7_off:x}, mtd10=0x{mtd10_off:x}, "
                f"size=0x{mtd10_size:x}); refusing to write.")

        print("[*] Reading and validating bank headers ...")
        hdr0 = persist_read_remote(tn, "/dev/mtd7", 0, BLOCK_SIZE, base_url, routes,
                                   one_shot, uploads, upload_events, label="bank 0 header")
        info0 = parse_bank_header(hdr0)
        if (not info0 or info0["payload_len"] != BANK0_PAYLOAD_LEN
                or info0["entry_len"] != BANK0_ENTRY_LEN
                or info0["version"] != BANK0_VERSION or info0["date"] != BANK0_DATE):
            raise PersistAbort(
                f"Bank 0 header is not the supported {BANK0_VERSION}/{BANK0_DATE} build; refusing to write.")

        hdr1 = persist_read_remote(tn, "/dev/mtd8", 0, BLOCK_SIZE, base_url, routes,
                                   one_shot, uploads, upload_events, label="bank 1 header")
        info1 = parse_bank_header(hdr1)
        if (not info1 or info1["payload_len"] != BANK1_PAYLOAD_LEN
                or info1["entry_len"] != BANK1_ENTRY_LEN
                or info1["version"] != BANK1_VERSION or info1["date"] != BANK1_DATE):
            raise PersistAbort(
                "Bank 1 fallback header is invalid/unexpected; refusing to install without a known-good fallback bank.")

        prefix0 = int(info0["entry_len"]) - ROOTFS_IN_MTD7_OFF
        if prefix0 <= 0 or prefix0 % BLOCK_SIZE != 0:
            raise PersistAbort("Unsupported verified-prefix geometry.")
        verified_blocks = prefix0 // BLOCK_SIZE

        print(f"[*] Backing up bank 0 rootfs ({ROOTFS_SIZE} bytes) and checking its signed CRC ...")
        rootfs = persist_read_remote(tn, "/dev/mtd10", 0, ROOTFS_SIZE, base_url, routes,
                                     one_shot, uploads, upload_events, label="bank 0 rootfs")
        field_logs = ROOT / "field_logs"
        field_logs.mkdir(parents=True, exist_ok=True)
        backup_path = field_logs / f"mtd10_before_persist_{time.strftime('%Y%m%d_%H%M%S')}.bin"
        backup_path.write_bytes(rootfs)
        print(f"[+] Backup saved: {backup_path} ({len(rootfs)} bytes)")

        try:
            actual_crc = bank_payload_crc(hdr0, rootfs[:prefix0], int(info0["payload_len"]))
        except ValueError as exc:
            raise PersistAbort(f"Rootfs backup sanity check failed: {exc}")
        if actual_crc != info0["payload_crc"]:
            raise PersistAbort(
                "Bank 0 rootfs verified prefix does not match its signed header CRC "
                f"(got 0x{actual_crc:08x}, expected 0x{int(info0['payload_crc']):08x}). "
                "The rootfs was modified before this run; aborting before any write.")

        try:
            validate_rootfs_tail_layout(rootfs, verified_blocks)
        except ValueError as exc:
            raise PersistAbort(
                f"Unexpected rootfs block layout ({exc}); this installer expects the stock "
                f"layout with a free tail after block 0x{prefix0:x}. Aborting before any write.")

        prefix1 = int(info1["entry_len"]) - ROOTFS_IN_MTD7_OFF
        print(f"[*] Verifying bank 1 fallback payload ({prefix1} bytes) ...")
        b1_prefix = persist_read_remote(tn, "/dev/mtd8", ROOTFS_IN_MTD7_OFF, prefix1,
                                        base_url, routes, one_shot, uploads, upload_events,
                                        label="bank 1 rootfs prefix")
        try:
            b1_crc = bank_payload_crc(hdr1, b1_prefix, int(info1["payload_len"]))
        except ValueError as exc:
            raise PersistAbort(f"Bank 1 payload sanity check failed: {exc}")
        if b1_crc != info1["payload_crc"]:
            raise PersistAbort(
                "Bank 1 fallback payload failed its header CRC check; refusing to install "
                "because fallback boot would be unsafe.")

        # ---- Phase 1: install filler + hook on bank 0 ----
        print("[*] Writing incompressible filler + rcS hook into bank 0 rootfs ...")
        filler = secrets.token_bytes(FILLER_SIZE)
        persist_send_bytes(tn, "/var/tmp/.persist_fill", filler, base_url, routes,
                           one_shot, label="filler")
        persist_send_bytes(tn, "/var/tmp/.persist_hook", expected_hook, base_url, routes,
                           one_shot, label="rcS hook")

        write_cmd = (
            "mount -o remount,rw /; echo __RW=$?__; "
            f"cp /var/tmp/.persist_fill {FILLER_PATH}; echo __C1=$?__; "
            f"cp /var/tmp/.persist_hook {HOOK_PATH}; echo __C2=$?__; "
            f"chmod 755 {HOOK_PATH}; echo __CH=$?__; sync; "
            "mount -o remount,ro /; echo __RO=$?__; sync; "
            f"rm -f /var/tmp/.persist_fill /var/tmp/.persist_hook; "
            f"ls -l {FILLER_PATH} {HOOK_PATH} 2>/dev/null; grep ' / ' /proc/mounts")
        out = tn.cmd(write_cmd, timeout=90)
        markers_ok = all(m in out for m in ("__RW=0__", "__C1=0__", "__C2=0__",
                                             "__CH=0__", "__RO=0__"))
        sizes_ok = (parse_ls_size(out, FILLER_PATH) == FILLER_SIZE
                    and parse_ls_size(out, HOOK_PATH) == len(expected_hook))
        ro_ok = "jffs2 ro" in out
        if not (markers_ok and sizes_ok and ro_ok):
            raise PersistAbort(
                "Failed to write the hook/filler cleanly to rootfs. Do not reboot blindly; "
                f"backup is at {backup_path}. Output: {out[-400:]}")

        print("[*] Verifying the hook JFFS2 nodes are outside the signed prefix ...")
        prefix_now = persist_read_remote(tn, "/dev/mtd10", 0, prefix0, base_url, routes,
                                         one_shot, uploads, upload_events,
                                         label="bank 0 prefix after write")
        changed_blocks = find_changed_blocks(rootfs[:prefix0], prefix_now)
        if not changed_blocks:
            raise PersistAbort("No rootfs change detected after hook install; aborting.")
        if b"S99autorun" in prefix_now:
            raise PersistAbort(
                "Hook nodes unexpectedly landed inside the verified prefix; "
                f"do not reboot blindly. Backup: {backup_path}")

        outside_start = verified_blocks * BLOCK_SIZE
        outside_total = len(rootfs) - outside_start
        hook_block: Optional[int] = None
        for window_off in range(0, outside_total, 0x200000):
            window_len = min(0x200000, outside_total - window_off)
            window = persist_read_remote(tn, "/dev/mtd10", outside_start + window_off, window_len,
                                         base_url, routes, one_shot, uploads, upload_events,
                                         chunk_size=0x200000, label="rootfs tail")
            rel = window.find(b"S99autorun")
            if rel != -1:
                hook_block = (outside_start + window_off + rel) // BLOCK_SIZE
                break
        if hook_block is None:
            raise PersistAbort(
                "Hook JFFS2 nodes were not found outside the verified prefix; "
                f"do not reboot blindly. Backup: {backup_path}")

        print(f"[+] Hook nodes verified in rootfs block 0x{hook_block * BLOCK_SIZE:x} "
              f"(outside verified 0x{prefix0:x} prefix).")
        print("[*] Verified-prefix blocks to restore on bank 1: "
              + ", ".join(f"0x{i * BLOCK_SIZE:x}" for i in changed_blocks))

        # ---- Phase 2: reboot into bank 1 fallback and restore the touched prefix block(s) ----
        print("[*] Switching to bank 1 fallback and rebooting (router internet pauses ~1 min) ...")
        sw = tn.cmd("upgradetest switchver 2>&1; echo __SW_RC=$?__", timeout=20)
        bnum = persist_read_boot_image_num(tn)
        if "__SW_RC=0__" not in sw or bnum != 1:
            # The modified verified prefix still forces U-Boot fallback, but tell the user.
            print("[!] upgradetest switchver did not report BootImageNum=1; "
                  "U-Boot will still fall back to bank 1 because bank 0's verified prefix was changed.")

        tn = persist_reboot_and_connect(
            tn, ip, args, serial, diag, creds_cache_file,
            expect_index=1, expect_base=BANK1_BASE, expect_version=BANK1_VERSION,
            label="bank 1 fallback")

        persist_send_bytes(tn, "/var/tmp/flashblock", (PAYLOAD / "flashblock").read_bytes(),
                           base_url, routes, one_shot, mode="755", label="flashblock")
        for idx in changed_blocks:
            rootfs_off = idx * BLOCK_SIZE
            mtd7_offset = ROOTFS_IN_MTD7_OFF + rootfs_off
            block = rootfs[rootfs_off:rootfs_off + BLOCK_SIZE]
            restored = False
            for _attempt in range(2):
                persist_send_bytes(tn, "/var/tmp/restore_block.bin", block, base_url, routes,
                                   one_shot, label=f"restore block 0x{rootfs_off:x}")
                fb = tn.cmd(
                    f"/var/tmp/flashblock /dev/mtd7 0x{mtd7_offset:x} 0x{BLOCK_SIZE:x} "
                    "/var/tmp/restore_block.bin; echo __FB_RC=$?__", timeout=60)
                if "__FB_RC=0__" not in fb:
                    continue
                readback = persist_read_remote(tn, "/dev/mtd7", mtd7_offset, BLOCK_SIZE,
                                               base_url, routes, one_shot, uploads,
                                               upload_events, chunk_size=BLOCK_SIZE,
                                               label=f"readback block 0x{rootfs_off:x}")
                if readback == block:
                    restored = True
                    break
            if not restored:
                raise PersistAbort(
                    f"Failed to restore verified-prefix block 0x{rootfs_off:x} on bank 1. "
                    "Router remains on bank 1; do NOT switch to bank 0. "
                    f"Backup: {backup_path}")
            print(f"    restored + verified block 0x{rootfs_off:x} (mtd7 offset 0x{mtd7_offset:x}).")

        # ---- Phase 3: switch back to bank 0 and verify automatic boot bring-up ----
        print("[*] Switching back to bank 0 and rebooting ...")
        sw = tn.cmd("upgradetest switchver 2>&1; echo __SW_RC=$?__", timeout=20)
        bnum = persist_read_boot_image_num(tn)
        if "__SW_RC=0__" not in sw or bnum != 0:
            raise PersistAbort(
                "upgradetest switchver did not set BootImageNum=0; not rebooting. "
                "Bank 0 is restored and valid; run 'upgradetest switchver' + reboot from the router shell. "
                f"Backup: {backup_path}")

        tn = persist_reboot_and_connect(
            tn, ip, args, serial, diag, creds_cache_file,
            expect_index=0, expect_base=BANK0_BASE, expect_version=BANK0_VERSION,
            label="bank 0 with persistence")

        ls_out = tn.cmd(f"ls -l {HOOK_PATH} 2>/dev/null; echo __HOOK_RC=$?__", timeout=10)
        hook_text = _read_remote_text(tn, HOOK_PATH)
        if (parse_ls_size(ls_out, HOOK_PATH) != len(expected_hook)
                or "__HOOK_RC=0__" not in ls_out
                or not _hook_content_ok(hook_text, expected_hook)):
            raise PersistAbort(
                "Bank 0 booted but /etc/rcS.d/S99autorun is missing or differs after JFFS2 mount. "
                f"Backup: {backup_path}")
        print("[+] /etc/rcS.d/S99autorun is present after boot.")

        if not require_onboarded:
            print(f"[+] Pre-persist raw rootfs backup kept at: {backup_path}")
            return

        print("[*] Waiting for automatic boot bring-up (25 s delay + repeater_up, up to 160 s) ...")
        deadline = time.time() + 160.0
        vf_out = ""
        verified = False
        while time.time() < deadline:
            try:
                if tn is None:
                    tn = persist_connect_shell(ip, args, serial, diag, creds_cache_file,
                                               allow_prompt=True, use_cache=True)
                vf_out = _verify_repeater(tn)
                if _repeater_verify_ok(vf_out):
                    verified = True
                    break
            except Exception:
                try:
                    if tn is not None:
                        tn.close()
                except Exception:
                    pass
                tn = None
            time.sleep(5)

        if not verified:
            blog = ""
            try:
                if tn is not None:
                    blog = tn.cmd("sed -n '1,60p' /userconfig/repeater_boot.log 2>/dev/null", timeout=15)
            except Exception:
                pass
            raise PersistAbort(
                "Bank 0 booted with the hook, but automatic repeater bring-up did not pass "
                "verify_repeater.sh within 160 s. Manual fallback: run ./start-repeater.sh --ip "
                f"{ip} --restore. Boot log tail: {blog[-500:]}")

        print(vf_out)
        blog = tn.cmd(
            "grep -E 'repeater_up start|association M4|udhcpc: ACK|repeater_up done' "
            "/userconfig/repeater_boot.log 2>/dev/null", timeout=15)
        print(blog)
        print("[+] Boot persistence installed and verified: bank 0 booted, S99autorun ran, repeater is healthy.")
        print(f"[+] Pre-persist raw rootfs backup kept at: {backup_path}")
    finally:
        if tn is not None:
            try:
                tn.close()
            except Exception:
                pass
        try:
            httpd.shutdown()
        except Exception:
            pass
