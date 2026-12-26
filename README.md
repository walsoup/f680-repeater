# F680 Wi-Fi repeater

Turn a stock ZTE ZXHN F680 (firmware `ZTEGF680606MA`) into a standalone routed NAT Wi-Fi repeater — on **5 GHz** (`apcli0`), **2.4 GHz** (`apclii0` via bundled GPL-source `mt7603e_ap.ko`), **automatic band fallback**, or **simultaneous dual-uplink** (5 GHz + 2.4 GHz deterministic policy routing + failover). No Ethernet backhaul, no EasyMesh, and no serial console.

> **Tested on:** ZTE ZXHN F680 V6.0 (`ZTEGF680V60`), firmware `ZTEGF680606MA`, Linux 4.1.25 (MT7615E + MT7603E).
> Use only on hardware you own. No proprietary ZTE firmware binaries are distributed here (`payload/mt7603e_ap.ko` is built from open-source GPL MediaTek C driver + patches in `research/mt7603_24g/patches/`). Read [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) before touching anything persistent.

![Simulated run: onboard the F680 (connect, pick upstream AP, apply config), then the AP to F680 to laptop repeater link.](docs/demo.gif)

## Requirements

- A ZTE F680 on firmware `ZTEGF680606MA` (other builds need their `mt7615_ap` `.bss` offset verified first).
- An upstream **5 GHz** and/or **2.4 GHz** Wi-Fi network (WPA2-PSK, Open, or WPA2-Enterprise EAP-TTLS/PAP). Everything needed for both 5 GHz and 2.4 GHz is bundled — `./start-repeater.sh` activates the 2.4 GHz driver automatically with one guided reboot (dead-man-switch protected).
- A laptop with Python 3 connected to the F680 over 2.4 GHz Wi-Fi or a LAN port.
- **Non-overlapping subnets:** the F680's LAN subnet cannot match your upstream network. If your main Wi-Fi uses `192.168.1.0/24`, move the F680 to another subnet (like `192.168.12.1`) first.

<details>
<summary>How to change the F680 LAN IP</summary>

1. Open the F680 web UI (usually `http://192.168.1.1` or `http://192.168.11.1`).
2. Go to **Local Network** (or **Network**) > **LAN** > **IPv4**.
3. Set the IPv4 address (for example `192.168.12.1`), update the DHCP pool to match (`192.168.12.100` to `192.168.12.200`), and click **Apply**.

> [!IMPORTANT]
> Never change `br0`'s IP with `ifconfig br0 <ip>` over telnet. `cspd`/`httpd` validate against the config database and will return `400 Bad Request` in the web UI. Always use the web UI or `sendcmd 1 DB set IPv4Address 0 IPAddress <ip>`.

</details>

## Setup

1. Clone the repo:

   ```bash
   git clone https://github.com/walsoup/f680-repeater.git
   cd f680-repeater
   ```

2. Connect your laptop to the F680's 2.4 GHz Wi-Fi or LAN port and check its gateway IP (`ipconfig` on Windows, `ip route | grep default` on Linux, `route -n get default | grep gateway` on macOS; usually `192.168.1.1` or `192.168.11.1`).
3. Run the onboarding script with `--ip`:

   ```bash
   ./start-repeater.sh --ip <ROUTER_IP>    # Linux/macOS
   start-repeater.bat --ip <ROUTER_IP>     # Windows
   ```

   (`--ip` defaults to `192.168.12.1` if omitted.)

4. Follow the prompts:
   - On a fresh router, `./start-repeater.sh` offers to activate **2.4 GHz + Dual-Uplink** automatically (stages the bundled `mt7603e_ap.ko`, installs the safe dead-man-switch boot hook, asks `"Router will reboot now, continue? [Y/n]"`, and resumes right into the Wi-Fi scan). Answer `n` to stay instant 5 GHz-only with zero reboot.
   - Pick a network number (`1`) for single-band, or two numbers (`1,4`) for simultaneous 5 GHz + 2.4 GHz dual-uplink, and enter your password / Enterprise credentials.
5. Once the script finishes and passes its HTTP check, connect any client to the F680's Wi-Fi or LAN ports.

If anything fails mid-run, `start-repeater` prints the likely cause and a redacted Markdown diagnostic report (credentials, MACs, emails, and public IPs stripped) for issues.

**Other flags:** `--band {5g,2.4g,auto,both}`, `--ssid2` / `--psk2` / `--enterprise2` (second network for dual-uplink), `--driver-ko`, `--persist`, `--restore`, `--scan-only`, `--serve-only`, `--factory-pass`, `--enterprise`, `--ss`, and `--kcp`. Non-interactive runs accept `--ssid`, `--bssid`, `--channel`, `--psk`, and `--serial`.

<details>
<summary>2.4 GHz Upstream & Simultaneous Dual-Uplink (5 GHz + 2.4 GHz)</summary>

By default (no `--band`), onboarding scans **both** 5 GHz and 2.4 GHz so you can pick either band — or pick two networks (`1,4`) for simultaneous dual-uplink:

```bash
# Single-band 2.4 GHz (longer range through walls; leaves 5 GHz AP free for clients)
./start-repeater.sh --ip <ROUTER_IP> --band 2.4g --enterprise

# Automatic fallback (prefers 5 GHz, falls back to 2.4 GHz)
./start-repeater.sh --ip <ROUTER_IP> --band auto --enterprise

# Simultaneous dual-uplink (5 GHz apcli0 + 2.4 GHz apclii0 deterministic policy routing + failover)
./start-repeater.sh --ip <ROUTER_IP> --band both --enterprise
```

> **VPN Strongly Recommended for `--band both`:** Dual-uplink splits flows across two upstream IPs (great for per-connection throttling, unstable networks, or combining two APs for up to ~2x aggregate speed). Use a client VPN or `--ss` Shadowsocks so sites/sessions don't see your IP jump between uplinks.

Full details and driver build instructions: [`docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md`](docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md).

</details>

<details>
<summary>WPA2-Enterprise (eduroam / 802.1X)</summary>

Supports EAP-TTLS with PAP inner auth via a static soft-float ARM binary (`eap_ttls`) that runs the TLS tunnel on the router and injects the derived PMK into `mt7615_ap`. (This took longer to crack than the main repeater function.)

```bash
./start-repeater.sh --ip <ROUTER_IP> --enterprise
```

Optional flags: `--eap-identity`, `--eap-password`, `--eap-anon-identity`, `--eap-ca`, `--tls12-only`. Passwords are read via `getpass` and uploaded to `/userconfig/eap_pass` (mode `600`) over a one-time HTTP token.

`--enterprise` also loads `f680_rsn_patch.ko` (<2 KB) to patch three verified `.text` offsets in `mt7615_ap.ko` (`0x90e08`, `0x4b91c`, `0x11ca54`) for RSN/PMF compatibility, then unloads immediately. It stays in RAM only and aborts without writing on any instruction mismatch.

</details>

## After a reboot

Every runtime file stays in `/userconfig`. Without the boot hook, the F680's local Wi-Fi and web UI come back normally, while `apcli0` and NAT stay off until you run:

```bash
./start-repeater.sh --ip <ROUTER_IP> --restore
```

(Or `sh /userconfig/restore_after_boot.sh` if you already have a root shell.)

**Automatic boot persistence:** Surviving cold reboots with no laptop works via `/etc/rcS.d/S99autorun` placed in the JFFS2 tail on bank 0 (outside U-Boot's `0x1500000` CRC32/RSA-verified prefix). Install and verify it on an onboarded router with:

```bash
./start-repeater.sh --ip <ROUTER_IP> --persist
```

Or add `--persist` to the onboarding command to install it in the same run:

```bash
./start-repeater.sh --ip <ROUTER_IP> --enterprise --persist
```

The `--persist` flow validates both firmware banks, backs up raw rootfs to `field_logs/`, uses bank 1 fallback with `payload/flashblock` to restore the one touched verified eraseblock, and verifies automatic bring-up across two automatic reboots (~3–5 min; keep the laptop on the F680 LAN/Wi-Fi, Ethernet preferred). Re-running it is idempotent and only verifies. Read [`docs/BOOT_PERSISTENCE.md`](docs/BOOT_PERSISTENCE.md) and [`docs/BOOT_PERSISTENCE_RE.md`](docs/BOOT_PERSISTENCE_RE.md) for details.

## How it works

Stock `mt7615_ap.ko` sends incoming `apcli0` frames into an IDM hardware-forward path (`idm0`) whenever `cg_hdswitch_on` (`/sys/module/mt7615_ap/sections/.bss + 0xf1c`) is `1`, so Linux never sees them. `/userconfig/kmemtool` zeroes that byte via `/dev/kmem` so `RtmpOsPktRcvHandle` falls through to `netif_rx`. From there `repeater_up.sh` pins the 5 GHz IRQ (`wlan4`) to CPU1, associates `apcli0` as a 3-address client, pulls a lease with a static Rust `udhcpc`, and sets up `MASQUERADE` NAT while leaving `br0`, `wlan0`, and `cspd` alone.

- [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md): bring-up flow and manual install steps
- [`docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md`](docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md): 2.4 GHz APCLI, in-source EAP-TTLS, dead-man-switch driver persistence, and simultaneous dual-uplink ECMP
- [`docs/OPENWRT_HARDWARE_NOTES.md`](docs/OPENWRT_HARDWARE_NOTES.md): ZX279128 SoC map, PCIe/DMA errata, Linux 4.1.25 ABI, flash/U-Boot notes, and full "what was tried and failed" reference for OpenWrt porting
- [`docs/TECHNICAL_REPORT.md`](docs/TECHNICAL_REPORT.md): root cause, disassembly, and packet captures
- [`docs/BOOT_PERSISTENCE.md`](docs/BOOT_PERSISTENCE.md) and [`docs/BOOT_PERSISTENCE_RE.md`](docs/BOOT_PERSISTENCE_RE.md): dual-bank verification and JFFS2 tail persistence
- [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md): hardware quirks (bogus `apcli0` drop counter, fixed MAC, firmware offsets)
- [`payload/README.md`](payload/README.md): router binaries and scripts

## Common issues

- **Factory unlock fails:** router rate limit. Wait 2 to 5 minutes and try again, or pass `--factory-pass` if your unit uses a custom factory password.
- **5 GHz network missing from scan:** make sure the upstream AP is actually 5 GHz, or set `UP_CHANNEL` and `UP_BSSID` directly in `/userconfig/upstream.conf` (check `wlandiagcli scan 1`).
- **`cg_hdswitch_on` is neither `01` nor `00`:** `mt7615_ap` is not ready or the `.bss` offset does not match your firmware. Do not write to `/dev/kmem`.
- **`udhcpc: socket: Address in use`:** an older `/userconfig/udhcpc` is holding port 68. Kill it and rerun `repeater_up.sh`, or reboot.
- **No DHCP lease on a new AP:** some APs drop broadcast DHCP from `apcli0`'s locally-administered MAC. Seed `/userconfig/last_lease` once with a temporary static IP on the upstream subnet so `repeater_up.sh` sends a unicast `DISCOVER`.
- **Client has no internet:** test from a client (router-origin ICMP/DNS is unreliable), check for subnet overlap, and run `sh /userconfig/verify_repeater.sh`.

## Credits and license

- Payload scripts, source code, and docs are MIT-licensed (`LICENSE`).
- Guided onboarding (`tools/onboard.py`, `tools/zte_factorymode.py`) is AGPL-3.0, adapted from douniwan5788's `zte_modem_tools` (`NOTICE`, `LICENSES/AGPL-3.0.txt`).
- PRs, bug reports, and `.bss` offset reports for other firmware builds are welcome. Keep credentials, personal MACs/IPs, and vendor firmware out of issues and PRs (see [`PRIVACY.md`](PRIVACY.md)).
- AI tools were used to help iterate on parts of the scripts, code, and docs. No warranty; use at your own risk.
