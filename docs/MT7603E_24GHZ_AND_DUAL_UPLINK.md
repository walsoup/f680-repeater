# 2.4 GHz APCLI & Simultaneous Dual-Uplink (5 GHz + 2.4 GHz)

The stock ZTE ZXHN F680 (`ZTEGF680606MA`) ships with `mt7603e_ap.ko` compiled with `HAS_APCLI=n`, so stock firmware can only connect to upstream Wi-Fi on 5 GHz (`apcli0` via `mt7615_ap.ko`).

We built a drop-in, source-patched **`mt7603e_ap.ko`** from MediaTek's MT7603E Linux AP v4.1.2.0 driver with:
- Full 2.4 GHz AP-Client (`apclii0`) support (`HAS_APCLI=y`).
- **In-source WPA2-Enterprise (EAP-TTLS/PAP) + PMF/SHA256 support** (`iwpriv apclii0 set ApCliPMK=<64 hex>`, EAPOL `0x888e` pass-through, AKM type 5 / SHA256 KDF) — **zero `/dev/kmem` patching required on 2.4 GHz!**
- All 3 ZTE ZX279128 hardware/kernel fixes (`fixed_pci_read_u32` PCIe lock, `arch_setup_dma_ops` coherent DMA + `kmalloc`/`virt_to_phys`, Linux 4.1 `vfs_read`/`vfs_write`).
- All 9 ZTE compatibility exports merged via Linux's `scripts/module-common.lds` (`__ksymtab`) so stock 5 GHz `mt7615_ap.ko` loads cleanly alongside it.

---

## Usage Modes (`--band`)

### 1. Foolproof One-Command Setup (Default)
Just run `./start-repeater.sh` (or `start-repeater.bat` on Windows) with no extra setup:

```bash
./start-repeater.sh              # or add --enterprise for WPA2-Enterprise
```

- On a fresh router (where `apclii0` isn't active yet), `start-repeater` automatically offers to enable 2.4 GHz + Dual-Uplink using the bundled `payload/mt7603e_ap.ko`, installs the safe dead-man-switch boot hook, asks **`Router will reboot now, continue? [Y/n]`**, waits for the router to come back online, and drops you straight into the unified 5 GHz + 2.4 GHz Wi-Fi picker.
- Pick **1** network (e.g. `2`) for single-band, or **2** networks (e.g. `1,4`) for simultaneous dual-uplink!

### 2. Single-Band Selection (`5g`, `2.4g`, or `auto`)
```bash
# 5 GHz only (stock mt7615_ap.ko, default legacy behavior)
./start-repeater.sh --ip <ROUTER_IP> --band 5g

# 2.4 GHz only (apclii0 via custom mt7603e_ap.ko; longer range through walls,
# leaves 5 GHz wlan4 free for full-duplex client LAN!)
./start-repeater.sh --ip <ROUTER_IP> --band 2.4g --enterprise

# Automatic fallback (prefers 5 GHz apcli0, seamlessly falls back to 2.4 GHz apclii0)
./start-repeater.sh --ip <ROUTER_IP> --band auto --enterprise
```

### 3. Simultaneous Dual-Uplink (`--band both`)
Connects **both** 5 GHz (`apcli0`) and 2.4 GHz (`apclii0`) at the same time — either to the same SSID on both bands, or to **two completely different upstream networks**:

```bash
# Same upstream network on both 5 GHz and 2.4 GHz:
./start-repeater.sh --ip <ROUTER_IP> --band both --enterprise --ssid "MyCampusWiFi"

# Two DIFFERENT upstream networks at once (e.g., 5 GHz WPA2-Enterprise + 2.4 GHz hotspot):
./start-repeater.sh --ip <ROUTER_IP> --band both \
  --enterprise --ssid "CampusWiFi" --eap-identity user@example.edu \
  --ssid2 "BackupHotspot" --psk2 "hotspotpass"
```

Optional ECMP weighting flags: `--weight-5g 2 --weight-24g 1` (default `1` and `1`).

> [!IMPORTANT]
> **Strongly Recommended for `--band both`: Use a VPN or Tunnel!**
> In dual-uplink mode, deterministic destination-IP policy routing distributes flows across both radios (`apcli0` 5 GHz and `apclii0` 2.4 GHz), and each radio gets its own upstream IP + NAT.
> - **Use a VPN** (either a client-side VPN like WireGuard/OpenVPN or the router's built-in `--ss` Shadowsocks gateway) so websites, games, and login sessions don't break when flows land on different upstream IPs. (Tip: if your VPN has a strict LAN killswitch, allow LAN access to `192.168.1.0/24` when running `start-repeater.sh`.)
> - **Why dual-uplink is awesome with a VPN/split-tunnel:**
>   - **Per-connection / per-client throttling:** each radio has a distinct MAC (`apcli0` vs `apclii0`) and IP, effectively unlocking up to **~2x aggregate throughput** across concurrent connections or multi-connection tunnels.
>   - **Unstable networks:** the watchdog checks both `apcli0` and `apclii0` independently and immediately fails over all traffic to the surviving radio if one band drops, while reconnecting in the background.

---

## How Dual-Uplink Routing Works on the F680

1. **Concurrent DHCP (`src/udhcpc.rs` -> `payload/udhcpc`):**
   Creates raw `AF_INET`/`SOCK_DGRAM` sockets and sets `SO_REUSEADDR=1` + `SO_BINDTODEVICE` **before** `bind(0.0.0.0:68)`, allowing two `udhcpc` instances (`apcli0` and `apclii0`) to acquire and renew leases simultaneously without `EADDRINUSE`.
2. **Strict ARP & RP Isolation (`payload/repeater_up.sh`):**
   Sets `rp_filter=2`, `arp_filter=1`, `arp_ignore=1`, and `arp_announce=2` on `all`, `default`, `apcli0`, and `apclii0` so dual interfaces on the same upstream subnet never cross-contaminate ARP tables.
3. **Per-Interface Policy Routing (`payload/udhcpc.script`):**
   - `apcli0` (5 GHz) writes `/userconfig/last_lease` and owns routing table `101` (`priority 101`, `from <IP5>/32`).
   - `apclii0` (2.4 GHz) writes `/userconfig/last_lease_24g` and owns routing table `102` (`priority 102`, `from <IP24>/32`).
4. **Deterministic Destination-Parity Split (`payload/repeater_up.sh`):**
   - **Why NOT Linux 4.1 `ip route ... nexthop` ECMP:** Linux 4.1.25's `fib_select_multipath` (prior to Linux 4.4's flow-hashed ECMP) does **per-packet** round-robin. With NAT (`MASQUERADE`), packet #1 gets SNATed to `apcli0`'s IP and packet #2 of the *same* TCP/UDP connection exits `apclii0` carrying `apcli0`'s IP — causing 60–70% packet loss and stalled streams!
   - Instead, `repeater_up.sh` keeps a single primary default route in `main` and installs a stateless `iptables -t mangle` chain `F680_DUAL` on `PREROUTING -i br0` (skipping private/LAN/multicast CIDRs):
     - Equal weights (`1:1`): even destination IPs (`-d 0.0.0.0/0.0.0.1`) get `fwmark 0x65` (`priority 111` -> table `101` / 5 GHz `apcli0`); odd destination IPs (`-d 0.0.0.1/0.0.0.1`) get `fwmark 0x66` (`priority 112` -> table `102` / 2.4 GHz `apclii0`).
     - Unequal weights (`--weight-5g 3 --weight-24g 1`): uses a 2-bit `/0.0.0.3` bitmask (75/25 split).
   - Every TCP/UDP/QUIC flow stays **100% pinned to one radio** with zero mid-stream flips, while traffic across different servers/CDNs/downloads splits cleanly across both radios.
   - If one radio fails a watchdog gateway ping, the watchdog immediately clears `F680_DUAL` and routes all traffic over the surviving radio, restoring `F680_DUAL` when both recover.

---

## Safe Boot Persistence for Custom `mt7603e_ap.ko` (Dead-Man's Switch)

We **never** overwrite `/kmodule/mt7603e_ap.ko` in flash. Instead, the 278-byte `/etc/rcS.d/S99autorun` stub (in Bank 0's unverified JFFS2 tail) implements a strict dead-man's switch before `pc&`/`cspd` starts:

1. If `/userconfig/try_mt7603` exists, `S99autorun` **immediately deletes and `sync`s it** BEFORE calling `/userconfig/pre_cspd.sh`.
2. `/userconfig/pre_cspd.sh` verifies `/userconfig/mt7603e_ap.ko`'s exact size against `/userconfig/mt7603e_ap.size` and runs `mount --bind /userconfig/mt7603e_ap.ko /kmodule/mt7603e_ap.ko` in RAM.
3. `cspd` runs its normal `insmod /kmodule/mt7603e_ap.ko workmode=%d` and `insmod /kmodule/mt7615_ap.ko` — both radios come up cleanly.
4. Once `repeater_up.sh` confirms `apclii0` is live and `/userconfig/mt7603_persist` exists, it re-arms `/userconfig/try_mt7603` + `sync` for the next clean reboot.
5. **Fail-safe:** If any future boot ever hangs or panics during driver load, `try_mt7603` was already deleted and synced — **one physical power-cycle always boots cleanly back to stock `/kmodule/mt7603e_ap.ko`!**

---

## Rebuilding `mt7603e_ap.ko` From Source (Optional / Advanced)

A prebuilt, scrubbed `payload/mt7603e_ap.ko` (compiled from open-source GPL MediaTek C driver + our patches) is already bundled so normal users never need to build anything. To audit or rebuild it yourself from clean upstream trees:

1. **Upstream sources:**
   - Linux `4.1.25` kernel headers (`linux-4.1.25.tar.xz` + [`research/mt7603_24g/refs/kernel_config_4.1.25`](../research/mt7603_24g/refs/kernel_config_4.1.25)).
   - MediaTek `MT7603e_LinuxAP_V4.1.2.0` (`mt7603_wifi`).
   - Android NDK Clang 19 + `ld.lld` (`armv7-linux-gnueabi`, `-mfloat-abi=soft`).
2. **Apply patches:**
   - Kernel headers: [`research/mt7603_24g/patches/linux_4.1.25_headers.patch`](../research/mt7603_24g/patches/linux_4.1.25_headers.patch)
   - MT7603E driver: [`research/mt7603_24g/patches/mt7603_wifi.patch`](../research/mt7603_24g/patches/mt7603_wifi.patch)
   - Build manifest: [`research/mt7603_24g/patches/dump.txt`](../research/mt7603_24g/patches/dump.txt)
3. **Build & link (must include `-T scripts/module-common.lds`!):**
   ```bash
   python research/mt7603_24g/scripts/build_driver.py 8
   ```
4. **Test your custom build directly:**
   ```bash
   ./start-repeater.sh --ip <ROUTER_IP> --band 2.4g --driver-ko /path/to/mt7603e_ap.ko
   ```
