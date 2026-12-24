# Boot persistence

## Status: solved (automatic boot works, verified across two reboots)

The F680 now brings the repeater up automatically after a cold boot. A tiny
`/etc/rcS.d/S99autorun` hook runs during `/etc/init.d/rcS`:

```sh
#!/bin/sh
( sleep 25; /userconfig/repeater_up.sh ) >/userconfig/repeater_boot.log 2>&1 &
exit 0
```

It is the same wrapper as `payload/autorun.sh`. The hook itself lives in the
JFFS2 tail of the rootfs partition **outside the U-Boot-verified image
prefix**, so the signed firmware image stays byte-identical and valid.

Two controlled reboots confirmed the full path with no laptop-side `--restore`:

```text
# /proc/cmdline
... U-Boot V6.0.20P10N1 20220414200429 0x1a00000 0x0 0x8f 0x83   (bank 0)

# /etc/rcS.d/
S99autorun  (96 bytes, -rwxr-xr-x)

# /userconfig/repeater_boot.log
=== repeater_up start ===
Thu Jan  1 00:00:30 UTC 1970
module + apcli0 ready
cg_before=01 -> cg_after=00
association M4 seen: apcli5g0 <upstream-bssid> ... TX_EAPOL_PAIR_MSG_4
udhcpc: ACK Some(198.51.100.112) router [198.51.100.1] lease Some(21600)
watchdog started pid=1352
=== repeater_up done ===

# apcli0: 198.51.100.112/24, default via 198.51.100.1
# client on F680 Wi-Fi: http://example.com/ -> HTTP 200
```

Full reverse-engineering notes (U-Boot addresses, header format, CRC algebra,
JFFS2 block map, helper internals, testing gotchas) are in
[`BOOT_PERSISTENCE_RE.md`](BOOT_PERSISTENCE_RE.md).

## Automated install (`--persist`)

After normal onboarding, install persistence with:

```bash
./start-repeater.sh --ip <ROUTER_IP> --persist
```

On an already-onboarded router this skips Wi-Fi onboarding and only installs
persistence. To onboard and persist in one command, add `--persist` together
with the onboarding flags (for example `--ssid ... --psk ... --persist` or
`--enterprise --persist`). It cannot be combined with `--scan-only` or
`--restore`.

What the foolproof flow does:

- Verifies active bank 0 (`ZTEGF680606MA`, base `0x1a00000`, index `0`) and
  validates both bank headers plus payload CRC32s (bank 1 must be intact as
  fallback), MTD geometry and the stock JFFS2 block layout.
- Saves a raw `mtd10` backup to `field_logs/mtd10_before_persist_*.bin`
  before writing anything.
- Sends a 300 KiB incompressible random filler + `payload/autorun.sh` to
  `/var/tmp`, copies them to `/etc/rcS.d/.fill` and
  `/etc/rcS.d/S99autorun` while rootfs is rw, then remounts ro.
- Re-reads the verified prefix from flash; requires `S99autorun` JFFS2 nodes
  to be in the unverified tail and records every changed verified-prefix
  block.
- Attempts `BootImageNum=1` and reboots; on this build `upgradetest switchver`
  no-ops on bank 0, but the intentionally changed verified prefix makes U-Boot
  fall back to bank 1 automatically. On bank 1 it uploads
  `payload/flashblock`, raw-restores the changed verified-prefix block(s) on
  inactive `mtd7` from the backup, and verifies readback byte-for-byte.
- Sets `BootImageNum=0` via `upgradetest switchver` (works on bank 1), reboots
  into bank 0, verifies hook content, waits for `S99autorun` +
  `repeater_up.sh`, and requires `verify_repeater.sh` `STATUS: OK`.
- Idempotent: if `/etc/rcS.d/S99autorun` already has the expected content and
  `verify_repeater.sh` passes, it prints `already installed` and exits.

Keep the computer on the F680 LAN/Wi-Fi (Ethernet preferred; avoid Wi-Fi
roaming to another network during the bank-1 phase). The flow takes ~3–5 min
because it performs two automatic router reboots. If a step fails after flash
mutation, the error includes the backup path and whether it is safe to retry.

## Why the earlier approaches failed

- Stock firmware ignores `/userconfig/autorun.sh`.
- `pc` loads `/lib/libbbx.so` from the verified rootfs; no userland hook loads
  a `/userconfig` drop-in.
- The F680 has **two firmware banks** and verifies the selected bank in
  U-Boot:

| Bank | Flash offset | Firmware | Notes |
| :--- | :--- | :--- | :--- |
| 0 (`kernel0`) | `0x1a00000` | `ZTEGF680606MA` (`V6.0.20P1N51_H`, 2022-04-14) | Repo target; rootfs alias `mtd10` starts at bank+`0x20000` |
| 1 (`kernel1`) | `0x4200000` | `ZTEGF680604MA` (`V6.0.20P1N51F`, 2021-04-19) | Factory fallback bank |

- `mtd2` ("others") stores `BootImageNum` (`0` = bank 0, `1` = bank 1).
  `upgradetest switchver` toggles it; the next reboot boots the other bank.
- Each bank starts with a signed image header (first 128 KiB eraseblock):
  magic `99999999 44444444 55555555 aaaaaaaa`, header at block+`0x114`,
  header CRC32 at +`0xcc`, payload length at header+`0x34` (`0x14ffdc0` on
  bank 0), payload CRC32 at header+`0x3c` (`0x68818728` on bank 0), payload
  starting at block+`0x240`. U-Boot checks both CRC32s and verifies a SHA-256
  + RSA signature (via `/tagparam/paramtag`) over bank+`0x114..0x1500000`.

The earlier rootfs edit removed the verified prefix's CRC match: our first
`/etc/rcS.d/S99autorun` write changed rootfs offset `0x14d4800..0x14d4fff`
(inside the verified prefix), so U-Boot rejected bank 0 and fell back to
bank 1. JFFS2 cannot put those old bytes back on its own.

## The crack: JFFS2 tail outside the verified prefix

The signed image covers bank+`0..0x1500000`. Since the rootfs partition starts
at bank+`0x20000` and is `0x27e0000` bytes long, only its first
`0x14e0000` bytes are verified. The remaining 152 eraseblocks
(`0x14e0000..0x27e0000`, ~19 MiB) are **never read by the signature check**.

The manual procedure originally used on the test unit (now automated by
`--persist`, kept here for reference/recovery):

1. On bank 0, remount `/` rw and fill the current JFFS2 write block's tail
   (rootfs block `0x14c0000`, which is still inside the verified prefix) by
   copying a compressible binary, e.g. `cp /etc/ctadmin /etc/rcS.d/.fill`.
   JFFS2 compressed the 134 KB file into the remaining ~46 KB of that block.
2. Create `/etc/rcS.d/S99autorun` with the `payload/autorun.sh` content and
   mode `755`; `sync`; remount `/` ro. Because the write buffer had moved on,
   its JFFS2 nodes landed in rootfs block `0x2180000` — outside the verified
   prefix.
3. Reboot. U-Boot rejects bank 0 (the filler changed the verified prefix) and
   falls back to bank 1; `BootImageNum` becomes `1`.
4. From bank 1, raw-restore the single touched prefix eraseblock (rootfs
   offset `0x14c0000..0x14e0000` = `mtd7` offset `0x14e0000`) from the
   pre-persist backup. `src/build_flashblock.py` builds the tiny ARM helper
   used for MEMERASE + write. The verified prefix is now byte-identical to
   the original, while the `S99autorun` JFFS2 nodes in block `0x2180000`
   remain.
5. On bank 1 run `upgradetest switchver` (sets `BootImageNum=0`) and reboot.
   U-Boot validates bank 0, boots it, and `rcS` runs `S99autorun`; after 25 s
   `repeater_up.sh` brings up `apcli0`, EAP, DHCP and NAT.

No bytes in the signed prefix remain changed. Keep it that way: mount `/`
read-only and avoid writing to the rootfs in normal operation. `/userconfig`
(`mtd5`) is still where `repeater_up.sh`, `upstream.conf`, `udhcpc`,
`eap_ttls`, logs and caches live.

## Fallback / recovery

- If `/userconfig/repeater_up.sh` or `upstream.conf` is missing, `S99autorun`
  fails harmlessly and writes the error to `/userconfig/repeater_boot.log`.
- Manual recovery still works after a reboot:
  `sh /userconfig/restore_after_boot.sh` or `./start-repeater.sh --restore`.
- If a future edit touches the verified prefix again, U-Boot will fall back to
  bank 1. Check `/proc/cmdline` (`0x1a00000 0x0` = bank 0, `0x4200000 0x1` =
  bank 1) and `/proc/csp/versionstates`. Restore the touched prefix
  eraseblocks from the pre-persist backup on the inactive bank, then use
  `upgradetest switchver` + reboot to return to bank 0.
- Never write raw MTD or the verified prefix without a full raw backup: there
  is no UART recovery.
