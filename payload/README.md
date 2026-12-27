# Payload

These are the files served to the F680. They are designed to live in
`/userconfig` (JFFS2 mtd5) and survive a reboot.

| File | What it is |
| :--- | :--- |
| `kmemtool` | 1 KB static ARM EABI5 helper for `/dev/kmem` read/write. Source: `src/build_kmemtool.py`. |
| `flashblock` | 17 KB static ARM MTD erase/write helper (`DEV HEX_OFF HEX_LEN SRC`, `MEMERASE` + write) used by `--persist` to restore one rootfs eraseblock on the inactive bank. Source: `src/build_flashblock.py`. |
| `udhcpc` | 441 KB static soft-float ARM DHCP client (sets `SO_REUSEADDR` + `SO_BINDTODEVICE` before `bind(:68)` so `apcli0` and `apclii0` can run concurrently). Source: `src/udhcpc.rs`. |
| `eap_ttls` | ~1.1 MB static soft-float ARM WPA2-Enterprise (EAP-TTLS/PAP) authenticator supporting both `mt7615_ap` (`/dev/kmem` PMK injection) and custom `mt7603e_ap` (`--pmk-method iwpriv`). Source: `src/eap_ttls/`. |
| `f680_rsn_patch.ko` | ~1.9 KB Linux 4.1.25 ARM module: unblocks WPA2-Enterprise RSN IE and PMF BIP cipher at 3 sites in `mt7615_ap.ko` under `stop_machine`. 5 GHz Enterprise only. Source: `src/build_rsn_patch.py`. |
| `mt7603e_ap.ko` | 1.89 MB Linux 4.1.25 ARM GPL module: source-patched MediaTek MT7603E driver with 2.4 GHz AP-Client (`apclii0`), in-source WPA2-Enterprise (`ApCliPMK`), ZX279128 PCIe/DMA fixes, and `mt7615_ap` compat exports. Bind-mounted in RAM at boot via `pre_cspd.sh`. Reproducible patches: `research/mt7603_24g/patches/`. |
| `udhcpc.script` | Dual-interface lease applier (`apcli0` -> policy table `101` / `last_lease`, `apclii0` -> policy table `102` / `last_lease_24g`); preserves ECMP multipath default route in `UP_BAND=both`. |
| `repeater_up.sh` | Dual-band bring-up (`UP_BAND=5g|2.4g|auto|both`): wait, SMP IRQ balancing, `cg` poke, enterprise RSN patch + EAP, 5G/2.4G scan & associate, concurrent DHCP, NAT, ECMP multipath + failover watchdog, and dead-man-switch re-arm. |
| `pre_cspd.sh` | Boot-time pre-`cspd` hook: validates `/userconfig/mt7603e_ap.ko` (against `/userconfig/mt7603e_ap.size` or `>= 1,000,000` B) and bind-mounts it over `/kmodule/mt7603e_ap.ko` in RAM before `cspd` runs `insmod`. |
| `restore_after_boot.sh` | Post-reboot recovery; preserves the failed boot log and reruns `repeater_up.sh`. |
| `verify_repeater.sh` | Read-only band-aware state/NAT/DNS/routing/IRQ check (supports `5g`, `2.4g`, `auto`, and `both`). |
| `autorun.sh` | 278-byte safe non-blocking wrapper with one-shot dead-man switch for `/userconfig/try_mt7603` -> `/userconfig/pre_cspd.sh`, plus `( sleep 25; repeater_up.sh ) &`. Installed as `/etc/rcS.d/S99autorun` by `--persist`. |
| `upstream.conf.example` | Credentials and band/dual-uplink template (`UP_BAND`, `UP24_*`, `UP_WEIGHT_*`). Copy to `/userconfig/upstream.conf`, fill, `chmod 600`. |
| `ss-redir` | 607 KB static soft-float ARM transparent Shadowsocks AEAD proxy (transparent `REDIRECT` + caching DNS-over-TCP). Opt-in via `--ss`; runs from `/userconfig/` with idle-guard/keepalive/256-conn caps. Source: `src/ss_redir/`. See `docs/SHADOWSOCKS_AND_MTU.md`. |
| `kcptun-client` | 1.8 MB static soft-float ARM KCPtun-RS client (Reed-Solomon 4:2 FEC over UDP) in front of Shadowsocks. Opt-in via `--kcp`; runs from `/userconfig/` with `--closewait 30`. See `docs/SHADOWSOCKS_AND_MTU.md` §3b and `docs/kcptun-rs-f680-lowmem.patch`. |

## Important

The prebuilt `eap_ttls` and `mt7603e_ap.ko` are stripped / scrubbed of
developer home-directory strings (`/tmp/...`) so no local machine paths are
published. Rebuilding them locally may embed your own paths.

No proprietary ZTE firmware binary is distributed in this repo. `autorun.sh` is the
wrapper content installed as `/etc/rcS.d/S99autorun` on the router; it gives
automatic boot persistence. It lives in the JFFS2 tail of the rootfs partition
outside the U-Boot-verified signed image prefix, so do not move or edit it with
normal rootfs writes. Do not replace `/lib/libbbx.so`; read
`docs/BOOT_PERSISTENCE.md` first.

Install or verify automatic persistence on an onboarded router with:

```sh
./start-repeater.sh --ip <ROUTER_IP> --persist
```

`--persist` is foolproof by design: it validates both firmware bank headers,
backs up raw rootfs to `field_logs/`, refuses unsupported/modified layouts,
installs the hook in the unverified JFFS2 tail, uses bank 1 fallback with
`flashblock` to restore the single touched verified eraseblock, switches back
and verifies automatic bring-up. If it is run on an already-persisted router it
only checks the hook/repeater and exits.

If the hook is missing or `/userconfig` was reset, the safe fallback after a
reboot is:

```sh
sh /userconfig/restore_after_boot.sh
```

## Confirmed Hardware Quirks

When maintaining or debugging router scripts, keep these verified findings in mind:

- **2.4 GHz upstream requires custom `mt7603e_ap.ko`:** Stock `mt7603e_ap.ko` (2.4 GHz) is compiled without `CONFIG_APCLI_SUPPORT`, operating strictly in Access Point mode. Only stock 5 GHz `mt7615_ap.ko` exposes `apcli0`. Building and staging the patched `mt7603e_ap.ko` (bind-mounted in RAM at boot via `pre_cspd.sh` and the dead-man switch in `autorun.sh`) enables `apclii0` alongside `mt7615_ap.ko`, unlocking `--band 2.4g`, `--band auto`, and simultaneous dual-uplink `--band both`. See `docs/MT7603E_24GHZ_AND_DUAL_UPLINK.md`.
- **Bogus `apcli0` rx_dropped counter:** `/proc/net/dev` and `ifconfig apcli0` report an uninitialized drop count (~3.3 billion) that fluctuates up and down. This is a stock `mt7615_ap.ko` driver statistics bug, not real packet loss. Forwarded client traffic operates with 0% real drop.
- **SMP IRQ balancing:** The dual-core Cortex-A9 SoC routes hardware interrupts to CPU0 by default. Under heavy Wi-Fi traffic, concurrent 5 GHz RX/TX, 2.4 GHz (`wlan0`), and Ethernet softirqs cause CPU0 starvation. `repeater_up.sh` dynamically routes the 5 GHz PCIe interrupt (`wlan4`) to CPU1 (`smp_affinity=2`) while CPU0 handles 2.4 GHz and Ethernet.
