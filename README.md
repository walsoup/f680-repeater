# F680 Wi-Fi Repeater

Turn a spare **ZTE ZXHN F680** router into a standalone Wi-Fi repeater — no Ethernet cable to your main router, no EasyMesh, and no hardware modding required.

It connects your F680 to any **5 GHz** or **2.4 GHz** Wi-Fi (including home WPA2, open/captive-portal, and university/eduroam WPA2-Enterprise), or even **two Wi-Fi networks at the same time** (5 GHz + 2.4 GHz) for automatic failover and extra aggregate speed, then shares the connection over the F680's own Wi-Fi and Ethernet ports.

> **Tested on:** ZTE ZXHN F680 V6.0 (`ZTEGF680V60`), firmware `ZTEGF680606MA`.
> Use only on hardware you own. Everything needed is bundled (no proprietary ZTE firmware dumps are distributed — the 2.4 GHz driver is compiled from open-source GPL MediaTek C source + patches in `research/mt7603_24g/patches/`).

![Simulated run: onboard the F680 (connect, pick upstream AP, apply config), then the AP to F680 to laptop repeater link.](docs/demo.gif)

## What you need

- A **ZTE F680** router (stock firmware `ZTEGF680606MA`).
- A **laptop or PC with Python 3** connected to the F680 (over its Wi-Fi or an Ethernet cable).
- The Wi-Fi name and password (or university login) you want to repeat.
- **Different router IP than your main Wi-Fi:** if your main Wi-Fi uses `192.168.1.x` *and* your F680 is also `192.168.1.1`, change the F680's LAN IP to something else (like `192.168.12.1`) first. *(Campus/ISP networks using `10.x` or `100.x` don't conflict with `192.168.1.1`.)*

<details>
<summary>How to change the F680's IP address (only needed if both networks use 192.168.1.x)</summary>

1. Open the F680 web page in your browser (usually `http://192.168.1.1` or `http://192.168.11.1`).
2. Go to **Local Network** (or **Network**) > **LAN** > **IPv4**.
3. Change the IP address to `192.168.12.1` and the DHCP range to `192.168.12.100` – `192.168.12.200`, then click **Apply**.

> [!IMPORTANT]
> Always change the LAN IP from the web page (or `sendcmd 1 DB set IPv4Address 0 IPAddress <ip>`), never via `ifconfig br0` over telnet.

</details>

## Quick Setup (3 steps)

1. **Download this repo:**

   ```bash
   git clone https://github.com/walsoup/f680-repeater.git
   cd f680-repeater
   ```

2. **Connect your laptop to the F680** (via its Wi-Fi or a LAN port).

3. **Run the setup script:**

   ```bash
   ./start-repeater.sh              # Linux / macOS
   start-repeater.bat               # Windows
   ```

   *(Using university / eduroam Wi-Fi? Add `--enterprise`: `./start-repeater.sh --enterprise`)*

4. **Follow the on-screen prompts:**
   - The script automatically finds your F680 (pass `--ip 192.168.x.1` only if auto-detect misses it).
   - **First run only:** it asks if you want to enable **2.4 GHz + Dual-Wi-Fi support** (requires one quick, safe reboot — if anything ever goes wrong, unplugging and replugging the router returns it straight to stock). Answer `n` if you only want instant 5 GHz with no reboot.
   - Pick a Wi-Fi number from the list (e.g. `1`), or pick **two** numbers (e.g. `1,4`) to connect to **both** a 5 GHz and a 2.4 GHz network at once.
   - Type the Wi-Fi password (or university username/password) and wait ~40 seconds.

5. **Done!** Once it prints the HTTP check succeeded, any phone, laptop, or console connected to your F680 has internet.

If anything goes wrong, the script explains why and prints a sanitized diagnostic report (passwords, MACs, and emails stripped) you can paste into an issue.

<details>
<summary>Connecting to 2.4 GHz, Auto-Fallback, or Two Wi-Fi Networks at Once (--band)</summary>

By default (no `--band`), the script scans **both** 5 GHz and 2.4 GHz and lets you pick one or two networks interactively. You can also choose a mode directly:

```bash
# 5 GHz only (fastest single band)
./start-repeater.sh --band 5g

# 2.4 GHz only (better range through walls; leaves the F680's 5 GHz Wi-Fi free for your devices)
./start-repeater.sh --band 2.4g

# Auto (prefers 5 GHz, automatically falls back to 2.4 GHz if 5 GHz drops)
./start-repeater.sh --band auto

# Dual-uplink: connect to BOTH a 5 GHz and a 2.4 GHz Wi-Fi at the same time
./start-repeater.sh --band both
# Optional: favor 5 GHz 75/25 instead of 50/50
./start-repeater.sh --band both --weight-5g 3 --weight-24g 1
```

> **Tip for `--band both`:** Because your router gets two separate upstream IP addresses (one per Wi-Fi band), **use a VPN** on your device (or `--ss` Shadowsocks on the router) so websites and games don't see your IP change between connections. With a VPN or multi-connection downloads, dual-uplink helps bypass per-connection throttling, smooths out unstable networks, and can combine two uplinks for higher total speed.

Full technical details and optional from-source driver rebuild steps: [`docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md`](docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md).

</details>

<details>
<summary>University / WPA2-Enterprise Wi-Fi (eduroam / 802.1X)</summary>

Supports **EAP-TTLS with PAP** inner authentication directly on the router:

```bash
./start-repeater.sh --enterprise
```

Optional flags: `--eap-identity`, `--eap-password`, `--eap-anon-identity`, `--eap-ca`, `--tls12-only` (and `*2` variants for a second network in `--band both`). Passwords are read securely and uploaded to `/userconfig/eap_pass` (mode `600`) over a one-time local HTTP token.

</details>

<details>
<summary>All CLI flags (scripting, Shadowsocks, KCPtun)</summary>

- **Band & dual-uplink:** `--band {5g,2.4g,auto,both}`, `--ssid2`, `--bssid2`, `--channel2`, `--psk2`, `--enterprise2`, `--weight-5g`, `--weight-24g`, `--driver-ko`
- **Non-interactive:** `--ip`, `--ssid`, `--bssid`, `--channel`, `--psk`, `--serial`, `--factory-pass`
- **Maintenance:** `--persist` (auto-start after power-cycles), `--restore` (re-enable repeater after reboot), `--scan-only`
- **Built-in proxy/FEC:** `--ss` (Shadowsocks), `--kcp` (KCPtun Reed-Solomon FEC) — see [`docs/SHADOWSOCKS_AND_MTU.md`](docs/SHADOWSOCKS_AND_MTU.md)

</details>

## Surviving power-cycles (Auto-start on boot)

If you unplug the router without boot persistence installed, your F680 comes back normally and you can re-enable the repeater with:

```bash
./start-repeater.sh --restore
```

To make the F680 **reconnect automatically every time it powers on** (no laptop needed), add `--persist` when running setup, or run it once afterwards:

```bash
./start-repeater.sh --persist
```

This backs up your router's firmware to `field_logs/`, safely installs the tiny startup hook outside the signed firmware region, and verifies automatic boot across two automatic reboots (~3–5 minutes; stay connected to the F680 while it runs). Details: [`docs/BOOT_PERSISTENCE.md`](docs/BOOT_PERSISTENCE.md).

## How it works (for tinkerers & OpenWrt porters)

Stock `mt7615_ap.ko` sends incoming `apcli0` frames into an IDM hardware-forward path (`idm0`) whenever `cg_hdswitch_on` (`/sys/module/mt7615_ap/sections/.bss + 0xf1c`) is `1`, so Linux never sees them. `/userconfig/kmemtool` zeroes that byte via `/dev/kmem` so `RtmpOsPktRcvHandle` falls through to `netif_rx`. From there `repeater_up.sh` pins the 5 GHz IRQ (`wlan4`) to CPU1, associates `apcli0` (and/or `apclii0` via the bundled source-patched `mt7603e_ap.ko`), pulls DHCP leases with a static Rust `udhcpc`, and sets up `MASQUERADE` NAT + auto-reconnect watchdog while leaving `br0` and `cspd` alone.

- [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md): bring-up flow and manual install steps
- [`docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md`](docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md): 2.4 GHz APCLI, in-source EAP-TTLS, dead-man-switch driver persistence, and simultaneous dual-uplink routing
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
