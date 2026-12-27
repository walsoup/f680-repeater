#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
F680 guided onboarding: factory unlock -> router-side Wi-Fi scan -> credentials
-> payload install -> repeater bring-up.

License: GNU Affero General Public License v3.0 (AGPL-3.0), because it uses the
FactoryMode handshake adapted from douniwan5788 / zte_modem_tools. The router
payload scripts and documentation are MIT; see NOTICE.
"""
import argparse
import tempfile
import getpass
import hashlib
import http.server
import os
import random
import re
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
PAYLOAD = ROOT / "payload"
sys.path.insert(0, str(ROOT / "tools"))

try:
    import requests  # noqa: F401
    from Crypto.Cipher import AES  # noqa: F401
    from zte_factorymode import unlock_factory_telnet, DEFAULT_USERS, DEFAULT_PASSWORDS
    from diagnostics import DiagnosticCollector
except Exception as exc:  # pragma: no cover
    print(f"[-] Cannot load the onboarding dependencies: {exc}")
    print("    Install: python3 -m pip install -r requirements.txt")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Minimal Telnet client (works on Python 3.13+, where telnetlib was removed)
# ---------------------------------------------------------------------------
class Telnet:
    IAC = 255
    DONT = 254
    DO = 253
    WONT = 252
    WILL = 251
    SB = 250
    SE = 240

    def __init__(self, ip: str, timeout: float = 10.0, port: int = 23):
        self.sock = socket.create_connection((ip, port), timeout=timeout)
        self.sock.settimeout(0.3)
        self.state = 0
        self.iac_cmd = 0

    def _send_iac(self, cmd: int, opt: int = None) -> None:
        data = bytes([self.IAC, cmd])
        if opt is not None:
            data += bytes([opt])
        try:
            self.sock.sendall(data)
        except OSError:
            pass

    def _feed(self, chunk: bytes) -> bytes:
        out = bytearray()
        for b in chunk:
            if self.state == 0:
                if b == self.IAC:
                    self.state = 1
                else:
                    out.append(b)
            elif self.state == 1:
                if b in (self.WILL, self.WONT, self.DO, self.DONT):
                    self.iac_cmd = b
                    self.state = 2
                elif b == self.SB:
                    self.state = 3
                elif b == self.IAC:
                    out.append(b)
                    self.state = 0
                else:
                    self.state = 0
            elif self.state == 2:
                # Keep the pty echo (needed for the command marker), accept SGA.
                if self.iac_cmd == self.WILL:
                    if b in (1, 3):       # ECHO, SGA
                        self._send_iac(self.DO, b)
                    else:
                        self._send_iac(self.DONT, b)
                elif self.iac_cmd == self.DO:
                    if b in (1, 3):
                        self._send_iac(self.WILL, b)
                    else:
                        self._send_iac(self.WONT, b)
                self.state = 0
            elif self.state == 3:
                if b == self.IAC:
                    self.state = 4
            elif self.state == 4:
                self.state = 0 if b == self.SE else 3
        return bytes(out)

    def read(self, timeout: float = 0.5) -> str:
        end = time.time() + timeout
        out = b""
        while time.time() < end:
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            out += self._feed(chunk)
        return out.decode("latin1", errors="replace")

    def read_until(self, needles, timeout: float = 10.0) -> str:
        text = ""
        end = time.time() + timeout
        while time.time() < end:
            text += self.read(0.5)
            low = text.lower()
            if any(n.lower() in low for n in needles):
                return text
        return text

    def drain(self) -> str:
        """Discard any stale unread bytes from the socket in non-blocking mode."""
        self.sock.setblocking(False)
        out = b""
        try:
            while True:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                out += self._feed(chunk)
        except (BlockingIOError, socket.error):
            pass
        finally:
            self.sock.setblocking(True)
            self.sock.settimeout(0.3)
        return out.decode("latin1", errors="replace")

    def read_until_count(self, marker: str, count: int, timeout: float = 30.0) -> str:
        text = ""
        end = time.time() + timeout
        while time.time() < end:
            text += self.read(0.2)
            if text.count(marker) >= count:
                parts = text.split(marker)
                if "#" in parts[-1] or "$" in parts[-1]:
                    return text
                text += self.read(0.1)
                return text
        return text

    def send(self, line: str) -> None:
        self.sock.sendall(line.encode("latin1", errors="replace") + b"\r\n")

    def login(self, user: str, password: str) -> str:
        prompt = self.read_until(["login:"], 10)
        if "login:" not in prompt.lower():
            raise RuntimeError("no login prompt (port 23 may be closed)")
        self.send(user)
        pw_prompt = self.read_until(["password:"], 10)
        if "password:" not in pw_prompt.lower():
            raise RuntimeError("no password prompt")
        self.send(password)
        shell = self.read_until(["#", "$"], 10)
        if "#" not in shell and "$" not in shell:
            raise RuntimeError("login failed (no root prompt)")
        return shell

    def cmd(self, command: str, timeout: float = 30.0) -> str:
        self.drain()
        # Marker uses letters G-Z so it never contains hex or decimal digits
        marker = "__END_" + "".join(random.choice("GHIJKLMNOPQRSTUVWXYZ") for _ in range(10)) + "__"
        self.send(command)
        self.send("echo %s" % marker)
        raw = self.read_until_count(marker, 2, timeout)
        return clean_cmd_output(raw, command, marker)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Temporary HTTP server for payload + one-time ephemeral files
# ---------------------------------------------------------------------------
class PayloadHandler(http.server.BaseHTTPRequestHandler):
    routes: Dict[str, bytes] = {}
    one_shot: Set[str] = set()

    def do_GET(self) -> None:
        data = None
        path = self.path.split("?")[0]
        if path.startswith("/payload/"):
            name = os.path.basename(path)
            f = PAYLOAD / name
            if f.is_file():
                data = f.read_bytes()
        elif path in self.routes:
            data = self.routes[path]
            if path in self.one_shot:
                # Wipe from memory immediately after serving
                del self.routes[path]

        if data is None:
            self.send_error(404)
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def shq(value: str) -> str:
    """Single-quote a value for /bin/sh (no newlines allowed)."""
    return "'" + value.replace("'", "'\\''") + "'"


def tcp_ok(ip: str, port: int = 80, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def local_ip(router_ip: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((router_ip, 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def verify_local_payload_checksums() -> None:
    """Layer A: Verify local payload files against tools/checksums.txt."""
    checksums_file = ROOT / "tools" / "checksums.txt"
    if not checksums_file.is_file():
        raise RuntimeError("Missing tools/checksums.txt in repository")

    for line in checksums_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        expected_hash, rel_path = parts[0], parts[1]
        target_file = ROOT / rel_path
        if not target_file.is_file():
            raise RuntimeError(f"Missing required payload file: {rel_path}")
        computed_hash = hashlib.sha256(target_file.read_bytes()).hexdigest()
        if computed_hash.lower() != expected_hash.lower():
            raise RuntimeError(
                f"Payload checksum mismatch for {rel_path}!\n"
                f"  Expected: {expected_hash}\n"
                f"  Computed: {computed_hash}\n"
                "Re-clone the repo or restore original files."
            )


def clean_cmd_output(raw_text: str, command: str, marker: Optional[str] = None) -> str:
    """
    Clean raw telnet session transcript for a command:
    - Normalizes \r\r\n and \r\n to \n.
    - Strips end-of-command marker and trailing shell prompt (/ # , # , etc.),
      even when the command output has no trailing newline (e.g. 01/ #  or 01__MARKER__).
    - Strips leading echoed command line, accounting for leading prompts (/ # )
      and terminal line wrapping across lines.
    - Strips echoed sentinel/marker command line (echo <marker>).
    - Preserves internal stdout newlines and content.
    """
    text = raw_text.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")

    # 1. End boundary: locate the last occurrence of the marker
    if marker:
        idx = text.rfind(marker)
        if idx != -1:
            text = text[:idx]

    # 2. Strip trailing prompt (/ #, #, $, or [path] #) and trailing whitespace/newlines
    while True:
        prompt_pattern = r"(?:\n)?(?:~|/[\w/.-]*|\b)?\s*[#$]\s*$"
        t_new = re.sub(prompt_pattern, "", text).rstrip("\n")
        if t_new == text:
            break
        text = t_new

    # 3. Helper to strip a single command echo, including terminal line-wraps
    def _strip_one_cmd(t: str, cmd: str) -> str:
        while True:
            t_new = re.sub(r"^(?:~|/[\w/.-]*|\b)?\s*[#$]\s*", "", t.lstrip("\n"))
            if t_new == t:
                break
            t = t_new
        c_clean = cmd.strip()
        if not c_clean:
            return t
        if t.startswith(c_clean):
            t = t[len(c_clean):]
            return t.lstrip("\n")
        # Match character-by-character allowing line-breaks injected by PTY wrapping
        i = 0
        j = 0
        while i < len(c_clean) and j < len(t):
            if t[j] == c_clean[i]:
                i += 1
                j += 1
            elif t[j] in "\n\x00":
                j += 1
            elif c_clean[i] == " " and t[j] == "\n":
                i += 1
                j += 1
            else:
                break
        if i == len(c_clean):
            t = t[j:]
            return t.lstrip("\n")
        return t

    text = _strip_one_cmd(text, command)
    if marker:
        text = _strip_one_cmd(text, f"echo {marker}")

    # Strip any residual prompt before stdout starts
    while True:
        t_new = re.sub(r"^(?:~|/[\w/.-]*|\b)?\s*[#$]\s*", "", text.lstrip("\n"))
        if t_new == text:
            break
        text = t_new

    return text.strip("\n")


def parse_kernel_hex_address(output: str) -> Tuple[Optional[int], Optional[str]]:
    """
    Extract a 0x-prefixed 8-hex-digit kernel address (>= 0x80000000).
    Returns (address_int, error_message).
    """
    found_any = None
    for line in output.splitlines():
        line = line.strip()
        m = re.search(r"\b0x([0-9a-fA-F]{8})\b", line)
        if m:
            val = int(m.group(1), 16)
            if val >= 0x80000000:
                return val, None
            found_any = val
    if found_any is not None:
        return None, f"Address 0x{found_any:08x} outside kernel space (< 0x80000000)"
    return None, "No 0x-prefixed 8-hex-digit address found"


def parse_cg_readback(output: str) -> Tuple[Optional[str], str]:
    """
    Parse cg_hdswitch_on byte from kmemtool read output.
    Returns (hex_byte, raw_or_error_token).
    hex_byte is '00' or '01' if valid 2-hex-digit readback found, else None.
    raw_or_error_token is the exact error code (e.g. Rfffffff2) or cleaned output.
    """
    cg_val = None
    err_token = None
    for line in output.splitlines():
        line = line.strip()
        if re.match(r"^[0-9a-fA-F]{2}$", line):
            cg_val = line.lower()
            break
        if re.match(r"^[OLRW][0-9a-fA-F]+", line) and not err_token:
            err_token = line

    raw_token = cg_val or err_token or output.strip() or "<empty>"
    return cg_val, raw_token


def parse_module_info(output: str, module_name: str = "mt7615_ap") -> Optional[str]:
    """Extract kernel module line from /proc/modules output, ignoring echoed commands."""
    prefix = module_name + " "
    for line in output.splitlines():
        line = line.strip()
        if line.startswith(prefix):
            return line
    return None


def parse_kernel_version(output: str) -> Optional[str]:
    """Extract Linux version string from /proc/version output."""
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Linux version "):
            return line
    return None


def parse_verify_kmem(output: str) -> Tuple[Optional[int], Optional[int], Optional[str]]:
    """
    Parse text and jt0 addresses from eap_ttls --verify-kmem output.
    Returns (text_addr, jt0_addr, error_message).
    """
    m_t = re.search(r"\btext:\s*0x([0-9a-fA-F]{8})\b", output)
    m_j = re.search(r"\bjt0:\s*0x([0-9a-fA-F]{8})\b", output)
    if not m_t or not m_j:
        return None, None, "Could not find text: 0x... or jt0: 0x... in output"
    t_val = int(m_t.group(1), 16)
    j_val = int(m_j.group(1), 16)
    if t_val < 0x80000000 or j_val < 0x80000000:
        return None, None, f"Addresses outside kernel space: text=0x{t_val:08x}, jt0=0x{j_val:08x}"
    return t_val, j_val, None


def parse_df_free_kb(output: str, mount: str = "/userconfig") -> Optional[int]:
    """Parse available free 1K-blocks for a mount point from BusyBox df -k."""
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("df ") or line.startswith("Filesystem "):
            continue
        parts = line.split()
        if mount in parts:
            idx = parts.index(mount)
            nums = [int(p) for p in parts[:idx] if p.isdigit()]
            if len(nums) >= 3:
                return nums[2]  # Available is 3rd numeric column
            elif len(nums) == 2:
                return nums[1]
            elif len(nums) == 1:
                return nums[0]
    return None


def parse_ls_size(output: str, path: str) -> Optional[int]:
    """Parse file byte size from BusyBox ls -l output."""
    basename = os.path.basename(path)
    for line in output.splitlines():
        line = line.strip()
        if not re.match(r"^[-ldcbps][rwxstST-]{9}\s+", line):
            continue
        if basename in line:
            parts = line.split()
            # -rwxr-xr-x 1 root root 1085536 Jan 1 00:00 /userconfig/eap_ttls
            if len(parts) >= 5 and parts[4].isdigit():
                return int(parts[4])
    return None


def parse_restore_status(restore_out: str, verify_out: str) -> Tuple[bool, str]:
    """
    Validate the execution output of restore_after_boot.sh and verify_repeater.sh.
    Returns (True, "OK") on success, or (False, error_summary).
    """
    # 1. Check repeater_up exit code in restore output
    if "repeater_up_rc=0" not in restore_out:
        m = re.search(r"repeater_up_rc=(\d+)", restore_out)
        rc = m.group(1) if m else "unknown"
        return False, f"restore_after_boot: repeater_up.sh failed with exit code {rc}."

    # 2. Check for STATUS: OK in verify output
    if "STATUS: OK" not in verify_out:
        if "STATUS: FAILED" in verify_out:
            errors = [line.strip() for line in verify_out.splitlines() if line.strip().startswith("ERROR:")]
            if errors:
                return False, f"verify_repeater: {errors[0]}"
            return False, "verify_repeater reported STATUS: FAILED."
        return False, "verify_repeater output missing STATUS: OK."

    # 3. Check for IP and default route failure markers
    if "ERROR: apcli0 has no IPv4 address assigned" in verify_out:
        return False, "verify_repeater: apcli0 has no IPv4 address assigned."
    if "ERROR: default route via apcli0 not found" in verify_out:
        return False, "verify_repeater: default route via apcli0 not found."

    return True, "OK"


def parse_scan(text: str, band: str = "5G"):
    """Parse the fixed-width wlandiagcli scan 0/1 table."""
    rows = []
    for line in text.splitlines():
        line = line.rstrip("\r")
        if len(line) < 80:
            continue
        ssid = line[0:35].rstrip()
        bssid = line[35:60].strip()
        if not re.match(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", bssid):
            continue
        sig = line[60:70].strip()
        ch = line[70:80].strip()
        sec = line[80:].strip().split()[0] if line[80:].strip() else ""
        if not ch.isdigit():
            continue
        if not ssid:
            ssid = "<hidden>"
        rows.append({"ssid": ssid, "bssid": bssid, "signal": sig,
                     "channel": ch, "security": sec, "band": band})
    return rows


def parse_site_survey_24g(text: str):
    """Parse MediaTek `iwpriv wlan0 get_site_survey` 2.4 GHz scan output."""
    rows = []
    bssid_re = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
    for line in text.splitlines():
        line = line.rstrip("\r")
        m_head = re.match(r"^\s*\d+\s+(\d+)\s+", line)
        if not m_head:
            continue
        ch = m_head.group(1)
        if not (1 <= int(ch) <= 14):
            continue
        m_bssid = bssid_re.search(line, m_head.end())
        if not m_bssid:
            continue
        bssid = m_bssid.group(1)
        ssid = line[m_head.end():m_bssid.start()].strip()
        if not ssid:
            ssid = "<hidden>"
        rest = line[m_bssid.end():].split()
        sec = rest[0] if len(rest) >= 1 else ""
        sig = (rest[1] + "%") if len(rest) >= 2 and rest[1].lstrip("-").isdigit() else (rest[1] if len(rest) >= 2 else "")
        rows.append({"ssid": ssid, "bssid": bssid, "signal": sig,
                     "channel": ch, "security": sec, "band": "2.4G"})
    return rows


def group_networks(rows):
    """One row per (SSID, band), preferring WPA2-PSK-AES and the strongest signal."""
    best = {}
    bands_present = {r.get("band", "5G") for r in rows}
    multi_band = len(bands_present) > 1
    for r in rows:
        sec = r["security"]
        try:
            sig = int(re.sub(r"[^0-9-]", "", r["signal"]) or -999)
        except ValueError:
            sig = -999
        pref = 1000 if ("WPA2-PSK-AES" in sec or "WPA2PSK/AES" in sec) else 0
        score = pref + sig
        key = (r["ssid"], r.get("band", "5G")) if multi_band else r["ssid"]
        if key not in best or score > best[key][0]:
            best[key] = (score, r)
    return [v[1] for v in best.values()]


def print_networks(nets, enterprise_mode: bool = False, show_band: bool = False) -> None:
    print()
    if show_band:
        print(f"  {'#':>3}  {'Band':<5} {'SSID':<30} {'BSSID':<18} {'Signal':>7}  {'Ch':>3}  Security")
        print("  " + "-" * 91)
        for i, n in enumerate(nets, 1):
            print(f"  {i:>3}  {n.get('band', '5G'):<5} {n['ssid'][:30]:<30} {n['bssid']:<18} "
                  f"{n['signal']:>7}  {n['channel']:>3}  {n['security']}")
    else:
        print(f"  {'#':>3}  {'SSID':<32} {'BSSID':<18} {'Signal':>7}  {'Ch':>3}  Security")
        print("  " + "-" * 86)
        for i, n in enumerate(nets, 1):
            print(f"  {i:>3}  {n['ssid'][:32]:<32} {n['bssid']:<18} "
                  f"{n['signal']:>7}  {n['channel']:>3}  {n['security']}")
    print()
    if enterprise_mode:
        print("  [*] Note: ZTE firmware often displays WPA2-Enterprise APs as 'No Security'")
        print("      in the Security column above. Select your network number as normal.\n")


def print_dual_uplink_vpn_notice() -> None:
    print()
    print("  [!] Dual-Uplink Mode (5 GHz + 2.4 GHz active simultaneously):")
    print("      Traffic flows are split across both upstream radios (ECMP multipath +")
    print("      automatic failover), which helps with per-connection throttling, unstable")
    print("      APs, or combining two separate networks for up to ~2x aggregate speed.")
    print("      NOTE: Because each radio gets its own upstream IP, you should almost")
    print("      certainly use a VPN (client VPN or --ss Shadowsocks) so websites and")
    print("      sessions do not see your source IP jump between uplinks.")
    print()


def start_server(port: int, routes: Dict[str, bytes], one_shot: Set[str]):
    PayloadHandler.routes = routes
    PayloadHandler.one_shot = one_shot
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    httpd = socketserver.ThreadingTCPServer(("0.0.0.0", port), PayloadHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def find_port(start: int = 8124) -> int:
    for port in range(start, start + 20):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free TCP port near 8124")


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------
def detect_router_ip() -> Optional[str]:
    """Auto-detect the F680 LAN IP by probing default gateway, 192.168.12.1, and 192.168.1.1."""
    candidates: List[str] = []
    try:
        out = subprocess.check_output(["ip", "-4", "route", "show", "default"],
                                      text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts:
                gw = parts[parts.index("via") + 1]
                if gw not in candidates:
                    candidates.append(gw)
    except Exception:
        pass
    for fallback in ("192.168.12.1", "192.168.1.1"):
        if fallback not in candidates:
            candidates.append(fallback)

    for cand in candidates:
        if tcp_ok(cand, 80, timeout=1.5):
            try:
                r = urllib.request.urlopen(f"http://{cand}/", timeout=2.0)
                body = r.read(2048).decode("utf-8", errors="ignore")
                if "ZTE" in body or "F680" in body or "webFac" in body or "gch" in body:
                    return cand
            except Exception:
                return cand
    return None


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="start-repeater",
        description="ZTE ZXHN F680 standalone repeater / bridge onboarding tool."
    )
    ap.add_argument("--ip", default=None,
                    help="router LAN IP (auto-detected if omitted: gateway, 192.168.12.1, or 192.168.1.1)")
    ap.add_argument("--serial", default=None,
                    help="GPON serial from the label (ZTEG...); used as a factory/root fallback")
    ap.add_argument("--factory-pass", default=None,
                    help="factorymode backdoor password (defaults to known ZTE keys like nE%%jA@5b)")
    ap.add_argument("--scan-only", action="store_true",
                    help="unlock + print the router-side 5G scan, do not install")
    ap.add_argument("--restore", action="store_true",
                    help="unlock + run /userconfig/restore_after_boot.sh, then exit")
    ap.add_argument("--persist", action="store_true",
                    help="install automatic boot persistence (verified-tail JFFS2 rcS hook + "
                         "raw restore helper) using two automatic reboots; alone on an "
                         "already-onboarded router it only installs persistence, combined with "
                         "onboarding flags it runs after onboarding")
    ap.add_argument("--ssid", default=None, help="non-interactive SSID")
    ap.add_argument("--bssid", default=None, help="non-interactive BSSID")
    ap.add_argument("--channel", default=None, help="non-interactive channel")
    ap.add_argument("--psk", default=None, help="non-interactive PSK (avoid; use interactive prompt)")

    # Dual-band / dual-uplink flags
    ap.add_argument("--band", default=None, choices=["5g", "2.4g", "auto", "both"],
                    help="upstream radio band: 5g, 2.4g, auto (5g -> 2.4g fallback), or "
                         "both (simultaneous dual-uplink ECMP; VPN recommended). "
                         "Omit to scan both bands and pick 1 or 2 networks interactively.")
    ap.add_argument("--ssid2", default=None,
                    help="second upstream SSID (2.4 GHz apclii0) for simultaneous dual-uplink (implies --band both)")
    ap.add_argument("--bssid2", default=None, help="optional BSSID for the 2.4 GHz second network")
    ap.add_argument("--channel2", default=None, help="optional channel (1-14) for the 2.4 GHz second network")
    ap.add_argument("--psk2", default=None, help="PSK for the 2.4 GHz second network (empty for Open)")
    ap.add_argument("--enterprise2", action="store_true",
                    help="enable WPA2-Enterprise (EAP-TTLS/PAP) on the 2.4 GHz second network")
    ap.add_argument("--eap-identity2", default=None,
                    help="WPA2-Enterprise identity for the 2.4 GHz second network (implies --enterprise2)")
    ap.add_argument("--eap-password2", default=None,
                    help="WPA2-Enterprise password for the 2.4 GHz second network")
    ap.add_argument("--eap-anon-identity2", default=None,
                    help="optional outer anonymous identity for the 2.4 GHz second network")
    ap.add_argument("--eap-ca2", default=None,
                    help="optional PEM root CA path for the 2.4 GHz second network")
    ap.add_argument("--tls12-only2", action="store_true",
                    help="restrict 2.4 GHz EAP-TTLS strictly to TLS 1.2")
    ap.add_argument("--weight-5g", default="1",
                    help="ECMP multipath weight for 5 GHz apcli0 in --band both mode (default: 1)")
    ap.add_argument("--weight-24g", default="1",
                    help="ECMP multipath weight for 2.4 GHz apclii0 in --band both mode (default: 1)")
    ap.add_argument("--driver-ko", default=None,
                    help="path to custom-compiled mt7603e_ap.ko (needed for 2.4 GHz / dual-uplink)")

    # Enterprise support flags (low-key opt-in)
    ap.add_argument("--enterprise", action="store_true",
                    help="enable WPA2-Enterprise (EAP-TTLS/PAP) client mode")
    ap.add_argument("--eap-identity", default=None,
                    help="WPA2-Enterprise username / inner identity (implies --enterprise)")
    ap.add_argument("--eap-password", default=None,
                    help="WPA2-Enterprise password (optional; securely prompted if omitted)")
    ap.add_argument("--eap-anon-identity", default=None,
                    help="optional outer anonymous identity for EAP-TTLS")
    ap.add_argument("--eap-ca", default=None,
                    help="path to local PEM root CA certificate for RADIUS server verification")
    ap.add_argument("--tls12-only", action="store_true",
                    help="restrict EAP-TTLS strictly to TLS 1.2")

    # Shadowsocks transparent gateway flags (opt-in)
    ap.add_argument("--ss", "--shadowsocks", dest="ss", action="store_true",
                    help="enable transparent Shadowsocks TCP gateway (ss-redir + iptables REDIRECT)")
    ap.add_argument("--ss-server", default=None,
                    help="Shadowsocks server IP or hostname (optionally host:port; implies --ss)")
    ap.add_argument("--ss-port", default=None,
                    help="Shadowsocks server port (default: 443)")
    ap.add_argument("--ss-method", default=None,
                    choices=["chacha20-ietf-poly1305", "aes-256-gcm"],
                    help="Shadowsocks AEAD cipher (default: chacha20-ietf-poly1305)")
    ap.add_argument("--ss-password", "--ss-pass", dest="ss_password", default=None,
                    help="Shadowsocks password (optional; securely prompted if omitted)")
    ap.add_argument("--ss-dns", default="1.1.1.1",
                    help="DNS forwarder override when Shadowsocks is active (default: 1.1.1.1)")
    ap.add_argument("--kcp", action="store_true",
                    help="enable KCPtun-RS (RS 4:2 FEC over UDP) in front of Shadowsocks (implies --ss)")
    ap.add_argument("--kcp-port", default="4000",
                    help="KCPtun UDP server port (default: 4000)")
    ap.add_argument("--kcp-datashard", default="4",
                    help="KCPtun Reed-Solomon data shards (default: 4)")
    ap.add_argument("--kcp-parityshard", default="2",
                    help="KCPtun Reed-Solomon parity shards (default: 2)")

    args = ap.parse_args()

    if args.eap_identity:
        args.enterprise = True
    if args.eap_identity2:
        args.enterprise2 = True
    if any([args.ssid2, args.bssid2, args.channel2, args.psk2, args.enterprise2]):
        args.band = "both"
    if args.kcp:
        args.ss = True
    if any([args.ss_server, args.ss_port, args.ss_method, args.ss_password]):
        args.ss = True

    if args.persist and (args.scan_only or args.restore):
        print("[-] --persist cannot be combined with --scan-only or --restore.")
        sys.exit(2)
    has_onboarding_flags = bool(args.ssid or args.bssid or args.channel or args.psk
                                or args.band or args.ssid2
                                or args.enterprise or args.enterprise2 or args.ss or args.kcp)

    diag = DiagnosticCollector("init", "Onboarding started")

    print()
    print("ZTE ZXHN F680 Standalone Repeater Onboarding")
    print("============================================")
    if args.enterprise:
        print("[Mode: WPA2-Enterprise (EAP-TTLS/PAP)]")
    print("Connect this computer to the F680's 2.4 GHz Wi-Fi or a LAN port.")
    print("The default LAN here is 192.168.12.1. If your F680 is still on the")
    print("ZTE factory default 192.168.1.1, pass --ip 192.168.1.1 only when you")
    print("are sure it is the F680, not the upstream AP.")
    print()

    # Layer A: Local Pre-Check
    print("[*] Layer A: Verifying local payload integrity (sha256) ...")
    try:
        verify_local_payload_checksums()
        print("[+] Local payload integrity verified.")
    except Exception as exc:
        diag.stage = "local_checksum"
        diag.summary = str(exc)
        diag.print_failure_screen()
        sys.exit(1)

    ip = args.ip
    if ip is None:
        print("[*] Auto-detecting F680 router IP ...")
        ip = detect_router_ip()
        if ip is None:
            diag.stage = "router_reachability"
            diag.summary = ("Could not auto-detect an F680 router on the default gateway, "
                            "192.168.12.1, or 192.168.1.1 (port 80 unreachable). Pass --ip explicitly.")
            diag.print_failure_screen()
            sys.exit(1)
        print(f"[+] Detected router at {ip}")
    elif not tcp_ok(ip, 80):
        diag.stage = "router_reachability"
        diag.summary = f"No web UI found at http://{ip}/ (port 80 unreachable)."
        diag.print_failure_screen()
        sys.exit(1)

    serial = (args.serial or "").strip().upper()
    if serial:
        diag.add_secret(serial)

    print()
    tn = None
    creds_cache_file = Path(tempfile.gettempdir()) / "f680_telnet_creds.txt"
    if tcp_ok(ip, 23):
        candidates = []
        if creds_cache_file.is_file():
            try:
                parts = creds_cache_file.read_text().strip().split()
                if len(parts) >= 2:
                    candidates.append((parts[0], parts[1]))
            except Exception:
                pass
        for cu, cp in candidates:
            try:
                test_tn = Telnet(ip, timeout=3.0)
                test_tn.login(cu, cp)
                tn = test_tn
                creds = (cu, cp)
                print(f"[+] Telnet port 23 already open; logged in with cached credentials (user {cu}).")
                break
            except Exception:
                pass

    if tn is None:
        print(f"[*] Unlocking factory telnet on {ip} ...")
        if args.factory_pass:
            passwords = [args.factory_pass]
        else:
            passwords = list(DEFAULT_PASSWORDS)
            if serial and serial not in passwords:
                passwords.append(serial)

        creds = unlock_factory_telnet(ip, 80, users=DEFAULT_USERS, passwords=passwords, verbose=False)
        if not creds:
            print("[-] Default factory passwords did not work (or FactoryMode is in 2-5 min cooldown).")
            try:
                factory_pw = getpass.getpass("GPON serial (ZTEG...) or factory password (Enter to skip): ").strip()
            except (EOFError, KeyboardInterrupt):
                factory_pw = ""
            if factory_pw:
                diag.add_secret(factory_pw)
                fb_pws = [factory_pw]
                if factory_pw.upper() != factory_pw:
                    fb_pws.append(factory_pw.upper())
                creds = unlock_factory_telnet(ip, 80, users=DEFAULT_USERS, passwords=fb_pws, verbose=False)

        if not creds:
            diag.stage = "factory_unlock"
            diag.summary = ("FactoryMode telnet unlock failed. If you ran multiple attempts recently, "
                            "wait 2-5 minutes for the router's FactoryMode cooldown and retry once.")
            diag.print_failure_screen()
            sys.exit(1)

        t_user, t_pass = creds
        print(f"[+] Root telnet unlocked (user {t_user}).")
        try:
            creds_cache_file.write_text(f"{t_user} {t_pass}\n")
            creds_cache_file.chmod(0o600)
        except Exception:
            pass

        tn = Telnet(ip)
        try:
            tn.login(t_user, t_pass)
        except Exception as exc:
            diag.stage = "telnet_login"
            diag.summary = f"Telnet login failed: {exc}"
            diag.print_failure_screen()
            sys.exit(1)
    print("[+] Root shell ready.")

    # Layer B: Router Preflight & Free Space Check
    print("[*] Layer B: Checking router kernel modules and flash storage ...")
    v_out = tn.cmd("cat /proc/version", timeout=10)
    k_ver = parse_kernel_version(v_out)
    if k_ver:
        diag.kernel_version = k_ver

    mod_out = tn.cmd("grep mt7615_ap /proc/modules 2>/dev/null", timeout=10)
    m_info = parse_module_info(mod_out, "mt7615_ap")
    if m_info:
        diag.module_info = m_info

    sec_out = tn.cmd("[ -f /sys/module/mt7615_ap/sections/.bss ] && [ -f /sys/module/mt7615_ap/sections/.text ] && echo __SECTIONS_OK__", timeout=10)
    have_5g_drv = "__SECTIONS_OK__" in sec_out
    apclii_out = tn.cmd("[ -e /sys/class/net/apclii0 ] && echo __APCLII0_OK__", timeout=10)
    have_24g_apcli = "__APCLII0_OK__" in apclii_out

    if args.band == "5g" and not have_5g_drv:
        diag.stage = "router_preflight"
        diag.summary = "mt7615_ap kernel module sections (.bss / .text) not found. 5 GHz Wi-Fi driver is not active."
        diag.recent_logs = sec_out
        diag.print_failure_screen()
        tn.close()
        sys.exit(1)
    if not have_5g_drv and not have_24g_apcli:
        diag.stage = "router_preflight"
        diag.summary = "Neither 5 GHz mt7615_ap nor 2.4 GHz apclii0 (custom mt7603e_ap.ko) is active."
        diag.recent_logs = sec_out + "\n" + apclii_out
        diag.print_failure_screen()
        tn.close()
        sys.exit(1)

    df_out = tn.cmd("df -k /userconfig", timeout=10)
    free_kb = parse_df_free_kb(df_out)
    diag.free_kb = free_kb
    required_kb = 1500
    if args.enterprise or args.enterprise2:
        required_kb += 1300
    if args.ss:
        required_kb += 700
    if args.kcp:
        required_kb += 1400
    if free_kb is not None and free_kb < required_kb:
        diag.stage = "router_preflight"
        diag.summary = f"Insufficient flash memory on /userconfig: {free_kb} KB free (required >= {required_kb} KB)."
        diag.recent_logs = df_out
        diag.print_failure_screen()
        tn.close()
        sys.exit(1)

    drv_summary = []
    if have_5g_drv:
        drv_summary.append("mt7615_ap (5G)")
    if have_24g_apcli:
        drv_summary.append("mt7603e_ap apclii0 (2.4G)")
    print(f"[+] Preflight passed: {', '.join(drv_summary)} active, {free_kb} KB available on /userconfig.")

    if args.persist and not has_onboarding_flags:
        chk = tn.cmd("[ -f /userconfig/repeater_up.sh ] && [ -f /userconfig/upstream.conf ] && "
                     "echo __PERSIST_ONBOARDED__", timeout=10)
        if "__PERSIST_ONBOARDED__" in chk:
            print("[*] --persist mode: router is already onboarded; skipping Wi-Fi onboarding.")
            tn.close()
            try:
                from persist import PersistAbort, run_persist_flow
                run_persist_flow(ip, args, diag, serial)
            except PersistAbort as exc:
                diag.stage = "persist"
                diag.summary = str(exc)
                diag.print_failure_screen()
                sys.exit(1)
            return

    if args.restore:
        chk = tn.cmd("[ -f /userconfig/restore_after_boot.sh ] && [ -f /userconfig/upstream.conf ] && echo __RESTORE_FILES_OK__", timeout=10)
        if "__RESTORE_FILES_OK__" not in chk:
            diag.stage = "restore_verification"
            diag.summary = ("Router /userconfig has not been onboarded yet (or was wiped). "
                            "Run ./start-repeater.sh without --restore.")
            diag.recent_logs = chk
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)
        print("[*] Running restore_after_boot.sh ...")
        out = tn.cmd("sh /userconfig/restore_after_boot.sh; echo __RESTORE_RC=$?__; "
                     "cat /userconfig/restore_after_boot.out", timeout=120)
        print(out)
        print("[*] Running verify_repeater.sh post-restore check ...")
        vf_out = tn.cmd("sh /userconfig/verify_repeater.sh; echo __VERIFY_RC=$?__; "
                        "cat /userconfig/verify_repeater.out", timeout=45)
        print(vf_out)
        diag.recent_logs = out + "\n" + vf_out

        ok, err_summary = parse_restore_status(out, vf_out)
        if not ok:
            diag.stage = "restore_verification"
            diag.summary = err_summary
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)

        print("[+] Restore completed successfully: repeater link and NAT confirmed OK.")
        tn.close()
        return

    # Foolproof one-command 2.4 GHz APCLI driver activation on fresh routers:
    # If apclii0 isn't live yet and bundled payload/mt7603e_ap.ko (or --driver-ko)
    # is available, offer/run automatic staging + safe dead-man-switch reboot,
    # then seamlessly continue into the dual-band scan & setup!
    if not have_24g_apcli and not args.scan_only and args.band != "5g":
        drv_candidate = Path(args.driver_ko).expanduser().resolve() if args.driver_ko else (PAYLOAD / "mt7603e_ap.ko")
        if drv_candidate.is_file():
            want_unlock = args.band in ("2.4g", "auto", "both") or bool(args.driver_ko)
            if not want_unlock:
                print()
                print("[*] 2.4 GHz AP-Client & Dual-Uplink driver is not active on this router yet.")
                try:
                    ans = input("    Enable 2.4 GHz + Dual-Uplink support now (one-time safe reboot)? [Y/n]: ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = "n"
                want_unlock = ans in ("", "y", "yes")

            if want_unlock:
                if free_kb is not None and free_kb < (len(drv_candidate.read_bytes()) // 1024 + 512):
                    diag.stage = "router_preflight"
                    diag.summary = f"Not enough space on /userconfig ({free_kb} KB free) to stage mt7603e_ap.ko."
                    diag.print_failure_screen()
                    tn.close()
                    sys.exit(1)

                try:
                    confirm_reboot = input("Router will reboot now, continue? [Y/n]: ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    confirm_reboot = "n"

                if confirm_reboot not in ("", "y", "yes"):
                    if args.band in ("2.4g", "both"):
                        print("[-] Reboot declined; cannot activate 2.4 GHz apclii0 without rebooting.")
                        tn.close()
                        sys.exit(1)
                    print("[*] Skipping 2.4 GHz activation; continuing with 5 GHz only.")
                else:
                    print("[*] Staging custom 2.4 GHz driver (mt7603e_ap.ko) + pre_cspd.sh ...")
                    drv_bytes = drv_candidate.read_bytes()
                    pre_bytes = (PAYLOAD / "pre_cspd.sh").read_bytes()
                    stage_port = find_port(8124)
                    stage_routes: Dict[str, bytes] = {}
                    stage_one_shot: Set[str] = set()
                    stage_httpd = start_server(stage_port, stage_routes, stage_one_shot)
                    try:
                        stage_host = local_ip(ip)
                        stage_base = f"http://{stage_host}:{stage_port}"
                        # Upload pre_cspd.sh
                        pre_tok = secrets.token_hex(8)
                        stage_routes[f"/pre-{pre_tok}.sh"] = pre_bytes
                        stage_one_shot.add(f"/pre-{pre_tok}.sh")
                        out = tn.cmd(
                            f"wget -q -O /userconfig/pre_cspd.sh.new {stage_base}/pre-{pre_tok}.sh && "
                            f"chmod 755 /userconfig/pre_cspd.sh.new && "
                            f"mv -f /userconfig/pre_cspd.sh.new /userconfig/pre_cspd.sh; ls -l /userconfig/pre_cspd.sh",
                            timeout=30,
                        )
                        if parse_ls_size(out, "/userconfig/pre_cspd.sh") != len(pre_bytes):
                            raise RuntimeError("Failed to upload /userconfig/pre_cspd.sh")
                        # Upload mt7603e_ap.ko (skip if exact size already staged)
                        ko_ls = tn.cmd("ls -l /userconfig/mt7603e_ap.ko 2>/dev/null", timeout=10)
                        if parse_ls_size(ko_ls, "/userconfig/mt7603e_ap.ko") != len(drv_bytes):
                            ko_tok = secrets.token_hex(8)
                            stage_routes[f"/ko-{ko_tok}.ko"] = drv_bytes
                            stage_one_shot.add(f"/ko-{ko_tok}.ko")
                            out = tn.cmd(
                                f"wget -q -O /userconfig/mt7603e_ap.ko.new {stage_base}/ko-{ko_tok}.ko && "
                                f"chmod 644 /userconfig/mt7603e_ap.ko.new && "
                                f"mv -f /userconfig/mt7603e_ap.ko.new /userconfig/mt7603e_ap.ko; ls -l /userconfig/mt7603e_ap.ko",
                                timeout=60,
                            )
                            if parse_ls_size(out, "/userconfig/mt7603e_ap.ko") != len(drv_bytes):
                                raise RuntimeError("Failed to upload /userconfig/mt7603e_ap.ko")
                        print(f"[+] Staged mt7603e_ap.ko ({len(drv_bytes)} bytes) and pre_cspd.sh.")
                        tn.cmd(
                            f"echo {len(drv_bytes)} > /userconfig/mt7603e_ap.size; "
                            f"echo 1 > /userconfig/mt7603_persist; "
                            f"echo 1 > /userconfig/try_mt7603; sync",
                            timeout=15,
                        )
                    except Exception as exc:
                        stage_httpd.shutdown()
                        diag.stage = "driver_stage"
                        diag.summary = f"Failed staging 2.4 GHz driver: {exc}"
                        diag.print_failure_screen()
                        tn.close()
                        sys.exit(1)
                    finally:
                        stage_httpd.shutdown()

                    hook_chk = tn.cmd(
                        "grep -q 'try_mt7603' /etc/rcS.d/S99autorun 2>/dev/null && echo __HOOK_READY__",
                        timeout=10,
                    )
                    from persist import (
                        BANK0_BASE,
                        BANK0_VERSION,
                        PersistAbort,
                        persist_connect_shell,
                        persist_reboot_and_connect,
                        run_persist_flow,
                    )
                    try:
                        if "__HOOK_READY__" in hook_chk:
                            print("[*] Boot hook already present; rebooting to load custom mt7603e_ap.ko ...")
                            tn = persist_reboot_and_connect(
                                tn, ip, args, serial, diag, creds_cache_file,
                                expect_index=0, expect_base=BANK0_BASE, expect_version=BANK0_VERSION,
                                label="2.4 GHz APCLI driver activation",
                            )
                        else:
                            print("[*] Installing safe dead-man-switch boot hook and rebooting ...")
                            tn.close()
                            tn = None
                            run_persist_flow(ip, args, diag, serial, require_onboarded=False)
                            tn = persist_connect_shell(
                                ip, args, serial, diag, creds_cache_file,
                                allow_prompt=True, use_cache=True,
                            )
                    except PersistAbort as exc:
                        diag.stage = "driver_activation"
                        diag.summary = str(exc)
                        diag.print_failure_screen()
                        if tn is not None:
                            tn.close()
                        sys.exit(1)

                    apclii_out = tn.cmd("[ -e /sys/class/net/apclii0 ] && echo __APCLII0_OK__", timeout=10)
                    have_24g_apcli = "__APCLII0_OK__" in apclii_out
                    if have_24g_apcli:
                        print("[+] 2.4 GHz AP-Client (apclii0) is now live alongside 5 GHz (apcli0)!")
                    else:
                        print("[!] Router rebooted, but apclii0 did not appear (fell back to stock driver).")
                        if args.band == "2.4g":
                            diag.stage = "driver_activation"
                            diag.summary = "apclii0 was not present after reboot; check /userconfig/mt7603_hook.log."
                            diag.print_failure_screen()
                            tn.close()
                            sys.exit(1)

    # Dual-band scan (default when --band is omitted, or filtered by --band 5g / 2.4g)
    scan_5g = (args.band in (None, "5g", "auto", "both")) and have_5g_drv
    scan_24g = (args.band in (None, "2.4g", "auto", "both")) and have_24g_apcli

    rows = []
    if scan_5g:
        print("[*] Scanning 5 GHz from the router ...")
        scan5_out = tn.cmd("wlandiagcli scan 1", timeout=35)
        rows.extend(parse_scan(scan5_out, band="5G"))
    if scan_24g:
        print("[*] Scanning 2.4 GHz from the router ...")
        if have_24g_apcli:
            scan24_out = tn.cmd("iwpriv wlan0 set SiteSurvey=1 >/dev/null 2>&1; sleep 3; iwpriv wlan0 get_site_survey", timeout=25)
            rows.extend(parse_site_survey_24g(scan24_out))
        else:
            scan24_out = tn.cmd("wlandiagcli scan 0", timeout=35)
            rows.extend(parse_scan(scan24_out, band="2.4G"))

    nets = group_networks(rows)
    show_band = (args.band is None) or (args.band in ("auto", "both")) or (len({n.get("band") for n in nets}) > 1)
    chosen = None
    chosen2 = None
    selected_band = args.band

    if not nets:
        print("[-] No parsable Wi-Fi networks found.")
        if args.scan_only:
            tn.close()
            return
        if args.ssid:
            chosen = {"ssid": args.ssid, "bssid": args.bssid or "",
                      "channel": args.channel or "", "security": "manual",
                      "band": "2.4G" if args.band == "2.4g" else "5G"}
        else:
            print("Enter the network manually (leave BSSID/channel empty to scan):")
            ssid = input("SSID: ").strip()
            if not ssid:
                diag.stage = "wifi_scan"
                diag.summary = "No SSID provided during manual network entry."
                diag.print_failure_screen()
                tn.close()
                sys.exit(1)
            chosen = {"ssid": ssid, "bssid": input("BSSID (optional): ").strip(),
                      "channel": input("Channel (optional): ").strip(),
                      "security": "manual", "band": "2.4G" if args.band == "2.4g" else "5G"}
    else:
        print_networks(nets, enterprise_mode=(args.enterprise or args.enterprise2), show_band=show_band)
        if not have_24g_apcli and scan_24g:
            print("  [*] Note: 2.4 GHz networks require the custom mt7603e_ap.ko driver")
            print("      (see docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md or pass --driver-ko).\n")
        if args.scan_only:
            tn.close()
            return
        if args.ssid:
            want_band = "2.4G" if args.band == "2.4g" else "5G"
            chosen = {"ssid": args.ssid, "bssid": args.bssid or "",
                      "channel": args.channel or "", "security": "manual", "band": want_band}
            for n in nets:
                if n["ssid"] == args.ssid and (args.band in (None, "auto") or n.get("band") == want_band):
                    chosen = dict(n)
                    if args.bssid:
                        chosen["bssid"] = args.bssid
                    if args.channel:
                        chosen["channel"] = args.channel
                    break
            if args.band == "both" and args.ssid2:
                chosen2 = {"ssid": args.ssid2, "bssid": args.bssid2 or "",
                           "channel": args.channel2 or "", "security": "manual", "band": "2.4G"}
                for n in nets:
                    if n["ssid"] == args.ssid2 and n.get("band") == "2.4G":
                        chosen2 = dict(n)
                        if args.bssid2:
                            chosen2["bssid"] = args.bssid2
                        if args.channel2:
                            chosen2["channel"] = args.channel2
                        break
        else:
            prompt_txt = (
                "Select network number (or two like '1,4' for simultaneous 5G + 2.4G dual-uplink): "
                if show_band else "Select network number: "
            )
            while True:
                raw = input(prompt_txt).strip()
                parts = [p.strip() for p in re.split(r"[\s,+]+", raw) if p.strip()]
                if len(parts) == 1 and parts[0].isdigit() and 1 <= int(parts[0]) <= len(nets):
                    chosen = nets[int(parts[0]) - 1]
                    break
                if len(parts) == 2 and all(p.isdigit() and 1 <= int(p) <= len(nets) for p in parts):
                    a, b = nets[int(parts[0]) - 1], nets[int(parts[1]) - 1]
                    if a.get("band") == b.get("band"):
                        print("  dual-uplink requires one 5G network and one 2.4G network")
                        continue
                    chosen = a if a.get("band") == "5G" else b
                    chosen2 = b if a.get("band") == "5G" else a
                    selected_band = "both"
                    break
                print("  enter a valid number (or two numbers '5G,2.4G') from the list")

    if selected_band is None:
        selected_band = "2.4g" if chosen.get("band") == "2.4G" else "5g"
    if selected_band == "both":
        print_dual_uplink_vpn_notice()
        if chosen2 is None and args.ssid2:
            chosen2 = {"ssid": args.ssid2, "bssid": args.bssid2 or "",
                       "channel": args.channel2 or "", "security": "manual", "band": "2.4G"}

    need_5g = selected_band in ("5g", "both") or (selected_band == "auto" and have_5g_drv)
    need_24g = selected_band in ("2.4g", "both", "auto")

    diag.add_secret(chosen.get("ssid"))
    diag.add_secret(chosen.get("bssid"))
    if chosen2:
        diag.add_secret(chosen2.get("ssid"))
        diag.add_secret(chosen2.get("bssid"))

    # Credential collection
    routes: Dict[str, bytes] = {}
    one_shot: Set[str] = set()
    eap_password = ""
    ca_bytes = b""
    eap_password2 = ""
    ca_bytes2 = b""

    if args.enterprise:
        eap_identity = args.eap_identity
        if not eap_identity:
            try:
                eap_identity = input(f"Enterprise identity / username for {chosen['ssid']}: ").strip()
            except (EOFError, KeyboardInterrupt):
                eap_identity = ""
        if not eap_identity:
            diag.stage = "association"
            diag.summary = "WPA2-Enterprise identity is required but was left empty."
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)
        diag.add_secret(eap_identity)

        eap_password = args.eap_password
        if eap_password is None:
            try:
                eap_password = getpass.getpass(f"Enterprise password for {eap_identity}: ")
            except (EOFError, KeyboardInterrupt):
                eap_password = ""
        if not eap_password:
            diag.stage = "association"
            diag.summary = "WPA2-Enterprise password is required but was left empty."
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)
        diag.add_secret(eap_password)

        eap_anon_id = args.eap_anon_identity
        if eap_anon_id:
            diag.add_secret(eap_anon_id)

        ca_path = args.eap_ca
        if ca_path is None and not args.eap_identity:
            try:
                ca_path_input = input("Path to root CA certificate (.pem) [press Enter to skip CA verification]: ").strip()
            except (EOFError, KeyboardInterrupt):
                ca_path_input = ""
            ca_path = ca_path_input if ca_path_input else None

        if ca_path:
            ca_p = Path(ca_path).expanduser().resolve()
            if not ca_p.is_file():
                diag.stage = "association"
                diag.summary = f"Root CA certificate not found at: {ca_path}"
                diag.print_failure_screen()
                tn.close()
                sys.exit(1)
            ca_text = ca_p.read_text(encoding="utf-8", errors="replace")
            pem_header = "-----BEGIN " + "CERTIFICATE-----"
            if pem_header not in ca_text:
                diag.stage = "association"
                diag.summary = f"Invalid PEM CA certificate: '{ca_path}' lacks '{pem_header}'."
                diag.print_failure_screen()
                tn.close()
                sys.exit(1)
            ca_bytes = ca_p.read_bytes()

        cfg_content = (
            f"UP_BAND={shq(selected_band)}\n"
            f"UP_AUTH='wpa2-eap'\n"
            f"UP_SSID={shq(chosen['ssid'])}\n"
            f"UP_PSK=''\n"
            f"UP_BSSID={shq(chosen['bssid'])}\n"
            f"UP_CHANNEL={shq(chosen['channel'])}\n"
            f"UP_EAP_IDENTITY={shq(eap_identity)}\n"
            f"UP_EAP_ANON_ID={shq(eap_anon_id or '')}\n"
            f"UP_EAP_CA={shq('/userconfig/eap_ca.pem' if ca_bytes else '')}\n"
            f"UP_EAP_TLS12_ONLY={'1' if args.tls12_only else '0'}\n"
        )
    else:
        psk = args.psk
        if psk is None:
            try:
                psk = getpass.getpass(
                    f"Wi-Fi password for {chosen['ssid']} (press Enter for Open AP): ")
            except (EOFError, KeyboardInterrupt):
                psk = ""
        if psk:
            diag.add_secret(psk)
        else:
            sec = str(chosen.get("security", "") or "")
            if "OPEN" in sec.upper() or sec in ("", "manual"):
                print("[*] Empty password: joining as Open / captive-portal (no WPA2 key).")
            else:
                ok = input(f"Security shows '{sec}' but the password is empty; "
                           "join as Open anyway? [y/N]: ").strip().lower()
                if ok != "y":
                    diag.stage = "association"
                    diag.summary = "Empty password provided for encrypted network."
                    diag.print_failure_screen()
                    tn.close()
                    sys.exit(1)

        cfg_content = (
            f"UP_BAND={shq(selected_band)}\n"
            f"UP_AUTH={'wpa2-psk' if psk else 'open'}\n"
            f"UP_SSID={shq(chosen['ssid'])}\n"
            f"UP_PSK={shq(psk)}\n"
            f"UP_BSSID={shq(chosen['bssid'])}\n"
            f"UP_CHANNEL={shq(chosen['channel'])}\n"
        )

    # Optional second (2.4 GHz) network credentials when UP_BAND='both'
    if selected_band == "both":
        cfg_content += (
            f"UP_WEIGHT_5G={shq(args.weight_5g)}\n"
            f"UP_WEIGHT_24G={shq(args.weight_24g)}\n"
        )
        if chosen2 and chosen2["ssid"] != chosen["ssid"]:
            if args.enterprise2:
                id2 = args.eap_identity2 or input(f"Enterprise identity for 2.4G {chosen2['ssid']}: ").strip()
                pw2 = args.eap_password2 if args.eap_password2 is not None else getpass.getpass(f"Enterprise password for {id2}: ")
                if not id2 or not pw2:
                    diag.stage = "association"
                    diag.summary = "2.4G WPA2-Enterprise identity/password cannot be empty."
                    diag.print_failure_screen()
                    tn.close()
                    sys.exit(1)
                diag.add_secret(id2)
                diag.add_secret(pw2)
                eap_password2 = pw2
                if args.eap_ca2:
                    ca_bytes2 = Path(args.eap_ca2).expanduser().resolve().read_bytes()
                cfg_content += (
                    f"UP24_AUTH='wpa2-eap'\n"
                    f"UP24_SSID={shq(chosen2['ssid'])}\n"
                    f"UP24_PSK=''\n"
                    f"UP24_BSSID={shq(chosen2['bssid'])}\n"
                    f"UP24_CHANNEL={shq(chosen2['channel'])}\n"
                    f"UP24_EAP_IDENTITY={shq(id2)}\n"
                    f"UP24_EAP_ANON_ID={shq(args.eap_anon_identity2 or '')}\n"
                    f"UP24_EAP_CA={shq('/userconfig/eap_ca_24g.pem' if ca_bytes2 else '')}\n"
                    f"UP24_EAP_TLS12_ONLY={'1' if args.tls12_only2 else '0'}\n"
                )
            else:
                psk2 = args.psk2
                if psk2 is None:
                    psk2 = getpass.getpass(
                        f"Wi-Fi password for 2.4G {chosen2['ssid']} (press Enter for Open AP): ")
                if psk2:
                    diag.add_secret(psk2)
                cfg_content += (
                    f"UP24_AUTH={'wpa2-psk' if psk2 else 'open'}\n"
                    f"UP24_SSID={shq(chosen2['ssid'])}\n"
                    f"UP24_PSK={shq(psk2)}\n"
                    f"UP24_BSSID={shq(chosen2['bssid'])}\n"
                    f"UP24_CHANNEL={shq(chosen2['channel'])}\n"
                )
        elif chosen2:
            # Same SSID on both bands: pin 2.4G BSSID/channel if discovered, reuse UP_* auth/creds
            cfg_content += (
                f"UP24_BSSID={shq(chosen2['bssid'])}\n"
                f"UP24_CHANNEL={shq(chosen2['channel'])}\n"
            )

    conf_token = secrets.token_hex(16)
    ss_password = ""
    if args.ss:
        ss_server = (args.ss_server or "").strip()
        ss_port = (args.ss_port or "").strip()
        if not ss_server:
            ss_server = input("Shadowsocks server IP/host (e.g. 198.51.100.10 or host:443): ").strip()
        if ":" in ss_server and not ss_port:
            host_part, port_part = ss_server.rsplit(":", 1)
            if port_part.isdigit():
                ss_server, ss_port = host_part.strip(), port_part
        if not ss_port:
            ss_port_in = input("Shadowsocks server port [443]: ").strip()
            ss_port = ss_port_in if ss_port_in else "443"
        if not ss_server:
            diag.stage = "association"
            diag.summary = "Shadowsocks server is required with --ss."
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)

        ss_method = args.ss_method
        if not ss_method:
            m_in = input("Shadowsocks method [chacha20-ietf-poly1305 / aes-256-gcm] (default chacha20-ietf-poly1305): ").strip()
            ss_method = m_in if m_in else "chacha20-ietf-poly1305"
        if ss_method not in ("aes-256-gcm", "chacha20-ietf-poly1305"):
            diag.stage = "association"
            diag.summary = f"Unsupported Shadowsocks method '{ss_method}'. Use aes-256-gcm or chacha20-ietf-poly1305."
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)

        ss_password = args.ss_password
        if ss_password is None:
            ss_password = getpass.getpass("Shadowsocks password: ")
        if not ss_password:
            diag.stage = "association"
            diag.summary = "Shadowsocks password cannot be empty."
            diag.print_failure_screen()
            tn.close()
            sys.exit(1)
        diag.add_secret(ss_password)

        try:
            ss_server_ip = socket.gethostbyname(ss_server)
        except OSError:
            ss_server_ip = ss_server

        cfg_content += (
            f"SS_ENABLE='1'\n"
            f"SS_SERVER={shq(ss_server)}\n"
            f"SS_SERVER_IP={shq(ss_server_ip)}\n"
            f"SS_PORT={shq(ss_port)}\n"
            f"SS_METHOD={shq(ss_method)}\n"
            f"SS_DNS={shq(args.ss_dns)}\n"
        )
        if args.kcp:
            cfg_content += (
                f"KCP_ENABLE='1'\n"
                f"KCP_PORT={shq(args.kcp_port)}\n"
                f"KCP_DS={shq(args.kcp_datashard)}\n"
                f"KCP_PS={shq(args.kcp_parityshard)}\n"
            )

    routes[f"/cfg-{conf_token}.conf"] = cfg_content.encode("utf-8")
    one_shot.add(f"/cfg-{conf_token}.conf")

    port = find_port(8124)
    httpd = start_server(port, routes, one_shot)
    host_ip = local_ip(ip)
    base = f"http://{host_ip}:{port}"
    print(f"[*] Payload server: {base}/")

    # Layer C: Verified Upload & Driver Fingerprint Guard
    print("[*] Layer C: Uploading payload and verifying driver offsets ...")
    base_files = ["kmemtool", "udhcpc", "udhcpc.script", "repeater_up.sh",
                  "restore_after_boot.sh", "verify_repeater.sh", "pre_cspd.sh"]
    files = list(base_files)
    if args.enterprise or args.enterprise2:
        files += ["eap_ttls"]
    if args.enterprise and need_5g:
        files += ["f680_rsn_patch.ko"]
    if args.ss:
        files += ["ss-redir"]
    if args.kcp:
        files += ["kcptun-client"]

    def upload_file(remote_path: str, url_token: str, expected_size: int, mode: str = "755") -> bool:
        """Upload data to router via HTTP wget and strictly verify byte size."""
        fname = os.path.basename(remote_path)
        out = tn.cmd(f"ls -l {remote_path} 2>/dev/null", timeout=10)
        actual_size = parse_ls_size(out, remote_path)
        if actual_size == expected_size:
            print(f"    {fname}: verified ({expected_size} bytes)")
            return True

        cmd = f"wget -q -O {remote_path} {base}/{url_token} && chmod {mode} {remote_path}; ls -l {remote_path}"
        out = tn.cmd(cmd, timeout=30)
        actual_size = parse_ls_size(out, remote_path)
        if actual_size == expected_size:
            print(f"    {fname}: uploaded and verified ({actual_size} bytes)")
            return True
        return False

    for fname in files:
        expected_size = (PAYLOAD / fname).stat().st_size
        remote_path = f"/userconfig/{fname}"
        if not upload_file(remote_path, f"payload/{fname}", expected_size, mode="755"):
            diag.stage = "upload_verification"
            diag.summary = f"Byte size mismatch for {fname}."
            diag.print_failure_screen()
            tn.close()
            httpd.shutdown()
            sys.exit(1)

    # Flush payload binaries and scripts to JFFS2 flash
    tn.cmd("sync", timeout=10)

    # Upload configuration and secrets via HTTP
    conf_bytes = cfg_content.encode("utf-8")
    conf_token = secrets.token_hex(8)
    routes[f"/cfg-{conf_token}.conf"] = conf_bytes
    one_shot.add(f"/cfg-{conf_token}.conf")
    cmd = (f"wget -q -O /userconfig/upstream.conf {base}/cfg-{conf_token}.conf && "
           f"chmod 600 /userconfig/upstream.conf; ls -l /userconfig/upstream.conf")
    out = tn.cmd(cmd, timeout=20)
    actual_size = parse_ls_size(out, "/userconfig/upstream.conf")
    if actual_size != len(conf_bytes):
        diag.stage = "upload_verification"
        diag.summary = "Failed to upload /userconfig/upstream.conf."
        diag.print_failure_screen()
        tn.close()
        httpd.shutdown()
        sys.exit(1)
    print(f"    upstream.conf: verified ({actual_size} bytes)")

    if args.enterprise:
        pass_bytes = eap_password.encode("utf-8")
        pass_token = secrets.token_hex(8)
        routes[f"/pass-{pass_token}.bin"] = pass_bytes
        one_shot.add(f"/pass-{pass_token}.bin")
        cmd = (f"wget -q -O /userconfig/eap_pass {base}/pass-{pass_token}.bin && "
               f"chmod 600 /userconfig/eap_pass; ls -l /userconfig/eap_pass")
        out = tn.cmd(cmd, timeout=20)
        actual_size = parse_ls_size(out, "/userconfig/eap_pass")
        if actual_size != len(pass_bytes):
            diag.stage = "upload_verification"
            diag.summary = "Failed to upload /userconfig/eap_pass."
            diag.print_failure_screen()
            tn.close()
            httpd.shutdown()
            sys.exit(1)
        print(f"    eap_pass: verified ({actual_size} bytes)")

        if ca_bytes:
            ca_token = secrets.token_hex(8)
            routes[f"/ca-{ca_token}.pem"] = ca_bytes
            one_shot.add(f"/ca-{ca_token}.pem")
            cmd = (f"wget -q -O /userconfig/eap_ca.pem {base}/ca-{ca_token}.pem && "
                   f"chmod 644 /userconfig/eap_ca.pem; ls -l /userconfig/eap_ca.pem")
            out = tn.cmd(cmd, timeout=20)
            actual_size = parse_ls_size(out, "/userconfig/eap_ca.pem")
            if actual_size != len(ca_bytes):
                diag.stage = "upload_verification"
                diag.summary = "Failed to upload /userconfig/eap_ca.pem."
                diag.print_failure_screen()
                tn.close()
                httpd.shutdown()
                sys.exit(1)
            print(f"    eap_ca.pem: verified ({actual_size} bytes)")
    else:
        # Clean any stale enterprise credentials and helper module on PSK/Open
        tn.cmd("rm -f /userconfig/eap_pass /userconfig/eap_ca.pem "
               "/userconfig/f680_rsn_patch.ko 2>/dev/null", timeout=10)

    if args.ss:
        ss_pass_bytes = ss_password.encode("utf-8")
        ss_pass_token = secrets.token_hex(8)
        routes[f"/sspass-{ss_pass_token}.bin"] = ss_pass_bytes
        one_shot.add(f"/sspass-{ss_pass_token}.bin")
        cmd = (f"wget -q -O /userconfig/ss_pass {base}/sspass-{ss_pass_token}.bin && "
               f"chmod 600 /userconfig/ss_pass; ls -l /userconfig/ss_pass")
        out = tn.cmd(cmd, timeout=20)
        actual_size = parse_ls_size(out, "/userconfig/ss_pass")
        if actual_size != len(ss_pass_bytes):
            diag.stage = "upload_verification"
            diag.summary = "Failed to upload /userconfig/ss_pass."
            diag.print_failure_screen()
            tn.close()
            httpd.shutdown()
            sys.exit(1)
        print(f"    ss_pass: verified ({actual_size} bytes)")

    if eap_password2:
        pass2_bytes = eap_password2.encode("utf-8")
        pass2_token = secrets.token_hex(8)
        routes[f"/pass2-{pass2_token}.bin"] = pass2_bytes
        one_shot.add(f"/pass2-{pass2_token}.bin")
        cmd = (f"wget -q -O /userconfig/eap_pass_24g {base}/pass2-{pass2_token}.bin && "
               f"chmod 600 /userconfig/eap_pass_24g; ls -l /userconfig/eap_pass_24g")
        out = tn.cmd(cmd, timeout=20)
        if parse_ls_size(out, "/userconfig/eap_pass_24g") != len(pass2_bytes):
            diag.stage = "upload_verification"
            diag.summary = "Failed to upload /userconfig/eap_pass_24g."
            diag.print_failure_screen()
            tn.close()
            httpd.shutdown()
            sys.exit(1)
        print(f"    eap_pass_24g: verified ({len(pass2_bytes)} bytes)")
        if ca_bytes2:
            ca2_token = secrets.token_hex(8)
            routes[f"/ca2-{ca2_token}.pem"] = ca_bytes2
            one_shot.add(f"/ca2-{ca2_token}.pem")
            cmd = (f"wget -q -O /userconfig/eap_ca_24g.pem {base}/ca2-{ca2_token}.pem && "
                   f"chmod 644 /userconfig/eap_ca_24g.pem; ls -l /userconfig/eap_ca_24g.pem")
            out = tn.cmd(cmd, timeout=20)
            if parse_ls_size(out, "/userconfig/eap_ca_24g.pem") != len(ca_bytes2):
                diag.stage = "upload_verification"
                diag.summary = "Failed to upload /userconfig/eap_ca_24g.pem."
                diag.print_failure_screen()
                tn.close()
                httpd.shutdown()
                sys.exit(1)
            print(f"    eap_ca_24g.pem: verified ({len(ca_bytes2)} bytes)")

    # Optional custom 2.4 GHz driver staging (mt7603e_ap.ko) + dead-man-switch persistence
    if need_24g:
        drv_path = Path(args.driver_ko).expanduser().resolve() if args.driver_ko else None
        if drv_path is None:
            for cand in (PAYLOAD / "mt7603e_ap.ko",
                         Path(tempfile.gettempdir()) / "opencode" / "build" / "mt7603e_ap.ko"):
                if cand.is_file():
                    drv_path = cand
                    break
        if drv_path and drv_path.is_file():
            drv_bytes = drv_path.read_bytes()
            ko_ls = tn.cmd("ls -l /userconfig/mt7603e_ap.ko 2>/dev/null", timeout=10)
            if parse_ls_size(ko_ls, "/userconfig/mt7603e_ap.ko") != len(drv_bytes):
                ko_tok = secrets.token_hex(8)
                routes[f"/ko-{ko_tok}.ko"] = drv_bytes
                one_shot.add(f"/ko-{ko_tok}.ko")
                cmd = (f"wget -q -O /userconfig/mt7603e_ap.ko.new {base}/ko-{ko_tok}.ko && "
                       f"chmod 644 /userconfig/mt7603e_ap.ko.new && "
                       f"mv -f /userconfig/mt7603e_ap.ko.new /userconfig/mt7603e_ap.ko; "
                       f"ls -l /userconfig/mt7603e_ap.ko")
                out = tn.cmd(cmd, timeout=60)
                if parse_ls_size(out, "/userconfig/mt7603e_ap.ko") != len(drv_bytes):
                    diag.stage = "upload_verification"
                    diag.summary = "Failed to upload custom mt7603e_ap.ko."
                    diag.print_failure_screen()
                    tn.close()
                    httpd.shutdown()
                    sys.exit(1)
                print(f"    mt7603e_ap.ko: uploaded and verified ({len(drv_bytes)} bytes)")
            else:
                print(f"    mt7603e_ap.ko: verified ({len(drv_bytes)} bytes)")
            tn.cmd(f"echo {len(drv_bytes)} > /userconfig/mt7603e_ap.size; "
                   f"echo 1 > /userconfig/mt7603_persist; "
                   f"echo 1 > /userconfig/try_mt7603; sync", timeout=15)

    # Flush configuration, credentials, and CA certificate to JFFS2 flash
    tn.cmd("sync", timeout=10)

    # Driver Fingerprint Guard: verify mt7615_ap offsets when 5 GHz is active
    if need_5g and have_5g_drv:
        bss_out = tn.cmd("cat /sys/module/mt7615_ap/sections/.bss 2>/dev/null", timeout=10)
        bss_addr, bss_err = parse_kernel_hex_address(bss_out)
        if bss_addr is None:
            diag.stage = "driver_fingerprint"
            diag.summary = f"Failed to read mt7615_ap .bss section base address: {bss_err} (raw: '{bss_out.strip()}')."
            diag.recent_logs = bss_out
            diag.print_failure_screen()
            tn.close()
            httpd.shutdown()
            sys.exit(1)
        bss_hex = f"{bss_addr:08x}"

        cg_out = tn.cmd(f"/userconfig/kmemtool /dev/kmem {bss_hex} f1c r", timeout=10)
        cg_val, cg_token = parse_cg_readback(cg_out)
        diag.cg_readback = cg_token
        if cg_val not in ("00", "01"):
            diag.stage = "driver_fingerprint"
            diag.summary = f"cg_hdswitch_on readback at .bss+0xf1c returned '{cg_token}' (expected '00' or '01'). Unsupported mt7615 driver build."
            diag.recent_logs = cg_out
            diag.print_failure_screen()
            tn.close()
            httpd.shutdown()
            sys.exit(1)

        if args.enterprise:
            rsn_sites = [
                ("WPAMakeRSNIE+0xf8", "90e08", ("90", "d0")),
                ("ApCliMlmeAssocReqAction+0x29c", "4b91c", ("90", "d0")),
                ("PMF_MakeRsnIeGMgmtCipher+0x5b", "11ca57", ("1a", "ea")),
            ]
            text_out = tn.cmd("cat /sys/module/mt7615_ap/sections/.text 2>/dev/null", timeout=10)
            text_addr, text_err = parse_kernel_hex_address(text_out)
            if text_addr is None:
                diag.stage = "driver_fingerprint"
                diag.summary = (f"Failed to read mt7615_ap .text section base address: "
                                f"{text_err} (raw: '{text_out.strip()}').")
                diag.recent_logs = text_out
                diag.print_failure_screen()
                tn.close()
                httpd.shutdown()
                sys.exit(1)
            text_hex = f"{text_addr:08x}"
            for site_name, offset_hex, expected_vals in rsn_sites:
                site_out = tn.cmd(
                    f"/userconfig/kmemtool /dev/kmem {text_hex} {offset_hex} r", timeout=10)
                site_val, site_token = parse_cg_readback(site_out)
                if site_val not in expected_vals:
                    exp_str = "' or '".join(expected_vals)
                    diag.stage = "driver_fingerprint"
                    diag.summary = (
                        f"{site_name} readback at .text+0x{offset_hex} returned "
                        f"'{site_token}' (expected '{exp_str}'). Unsupported mt7615 "
                        f"driver build.")
                    diag.recent_logs = site_out
                    diag.print_failure_screen()
                    tn.close()
                    httpd.shutdown()
                    sys.exit(1)
                print(f"[+] {site_name} readback: {site_val} (expected {' or '.join(expected_vals)}).")

            kmem_ver = tn.cmd("/userconfig/eap_ttls --verify-kmem; echo __VERIFY_KMEM_RC=$?__", timeout=15)
            diag.kmem_diag = kmem_ver
            if "__VERIFY_KMEM_RC=0" not in kmem_ver:
                diag.stage = "driver_kmem_guard"
                diag.summary = "eap_ttls --verify-kmem failed with non-zero exit code."
                diag.recent_logs = kmem_ver
                diag.print_failure_screen()
                tn.close()
                httpd.shutdown()
                sys.exit(1)

            t_val, j_val, k_err = parse_verify_kmem(kmem_ver)
            if t_val is None or j_val is None:
                diag.stage = "driver_kmem_guard"
                diag.summary = f"Driver compatibility check failed: {k_err}."
                diag.recent_logs = kmem_ver
                diag.print_failure_screen()
                tn.close()
                httpd.shutdown()
                sys.exit(1)

            exp_from = t_val + 0x902a4
            exp_to = t_val + 0x90244
            if j_val != exp_from and j_val != exp_to:
                diag.stage = "driver_kmem_guard"
                diag.summary = f"Driver compatibility check failed: jt0=0x{j_val:08x} (expected 0x{exp_from:08x} or 0x{exp_to:08x})."
                diag.recent_logs = kmem_ver
                diag.print_failure_screen()
                tn.close()
                httpd.shutdown()
                sys.exit(1)

    print("[+] Layer C passed: payload verified, driver offsets matched.")

    # Safe boot wrapper
    tn.cmd("cp /userconfig/autorun.sh /userconfig/autorun.sh.old 2>/dev/null", timeout=10)
    autorun_bytes = (PAYLOAD / "autorun.sh").read_bytes()
    if not upload_file("/userconfig/autorun.sh", "payload/autorun.sh", len(autorun_bytes), mode="755"):
        diag.stage = "upload_verification"
        diag.summary = "Byte size mismatch for autorun.sh."
        diag.print_failure_screen()
        tn.close()
        httpd.shutdown()
        sys.exit(1)
    tn.cmd("sync", timeout=10)

    # Clean old leases
    tn.cmd("rm -f /userconfig/last_lease /userconfig/lease_ok; echo __LEASE_CLEAN__", timeout=30)

    print("[*] Associating and enabling NAT (this takes ~40 s) ...")
    out = tn.cmd("sh /userconfig/repeater_up.sh; echo __RU_RC=$?__; "
                 "cat /userconfig/repeater_boot.log", timeout=120)
    diag.recent_logs = out
    print(out)
    if "__RU_RC=0" not in out:
        diag.stage = "association"
        diag.summary = "repeater_up.sh returned non-zero exit code."
        diag.print_failure_screen()
        tn.close()
        httpd.shutdown()
        sys.exit(1)

    # Layer D: Postflight Health Check
    print("[*] Layer D: Running postflight verification (verify_repeater.sh) ...")
    vf_out = tn.cmd("sh /userconfig/verify_repeater.sh; echo __VERIFY_RC=$?__; cat /userconfig/verify_repeater.out", timeout=45)
    diag.recent_logs = vf_out
    print(vf_out)
    tn.close()
    httpd.shutdown()

    if "__VERIFY_RC=0" not in vf_out or "STATUS: FAILED" in vf_out:
        diag.stage = "postflight_verify"
        diag.summary = "verify_repeater.sh reported one or more critical check failures."
        diag.print_failure_screen()
        sys.exit(1)

    print("[+] Layer D passed: router link and NAT status confirmed OK.")

    print()
    print("[*] Client-side HTTP test from this computer ...")
    try:
        with urllib.request.urlopen("http://example.com", timeout=10) as r:
            print(f"[+] HTTP {r.status} from the client path.")
    except Exception as exc:
        print(f"[!] Host HTTP test failed: {exc}")
        print("    If this computer is on the F680 Wi-Fi/LAN, check the verify output above.")
        print("    If it is on another network, connect to the F680 and retry the client test.")
    if args.persist:
        try:
            from persist import PersistAbort, run_persist_flow
            run_persist_flow(ip, args, diag, serial)
        except PersistAbort as exc:
            diag.stage = "persist"
            diag.summary = str(exc)
            diag.print_failure_screen()
            sys.exit(1)
        print()
        print("[+] Done. The F680 is now operating as a routed NAT repeater with automatic boot persistence.")
    else:
        print()
        print("[+] Done. The F680 is now operating as a routed NAT repeater.")
        print("    After a reboot, run: sh /userconfig/restore_after_boot.sh")
        print("    (Or run start-repeater --persist to install automatic boot persistence.)")


if __name__ == "__main__":
    main()
