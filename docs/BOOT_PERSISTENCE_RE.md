# Boot persistence: full reverse-engineering notes

These are the working notes from the 2026-12-24 session that finally got
automatic boot persistence working on the F680. Read this before touching
`/etc`, the dual-bank layout, `/dev/mtd*`, or U-Boot. The short version is in
[`BOOT_PERSISTENCE.md`](BOOT_PERSISTENCE.md).

## 1. What was already known / what was wrong

- Stock firmware does not run `/userconfig/autorun.sh`.
- `pc` (PID 610 in the current boot) maps `/lib/libbbx.so` from the stock
  rootfs; no userland hook loads a `/userconfig` drop-in.
- The USB stick (`/mnt/usb1_1`) contains `bold-fermi/`, `libomcipatch.so`,
  `db_user_cfg_mod.xml`, and an `autorun.sh`. Those are from an older attempt
  that assumed `/userconfig/cfg/libomcipatch.so` or a config DB tweak would run
  at boot. **It does not.** Those reports are not trustworthy; ignore them.
- The old `docs/BOOT_PERSISTENCE.md` assumed the only rootfs route was
  replacing `/lib/libbbx.so`. That is wrong in a more fundamental way: the
  rootfs lives inside a **signed, CRC-checked dual-bank firmware image**.

## 2. First breakthrough: a rootfs write gets rejected by U-Boot

We first added `/etc/rcS.d/S99autorun` with the normal JFFS2 path:

```sh
mount -o remount,rw /
# wrote /etc/rcS.d/S99autorun (96 bytes)
sync
mount -o remount,ro /
# reboot
```

After reboot the router came back in a different firmware:

| | Before reboot | After reboot |
| :--- | :--- | :--- |
| `/proc/cmdline` tail | `... 0x1a00000 0x0 0x8f 0x83` | `... 0x4200000 0x1 0x83 0x8f` |
| `/proc/csp/softVersion` | `ZTEGF680606MA` | `ZTEGF680604MA` |
| `/etc/zte_ver_num` | `V6.0.20P1N51_H` | `V6.0.20P1N51F` |
| `/etc` mtimes | `Apr 14 2022` | `Apr 19 2021` |
| `/lib/libbbx.so` | 12,591 bytes | 10,315 bytes |
| `/etc/rcS.d/S99modules` | 992 bytes | 1,046 bytes (extra `redirusb.ko`) |
| `/etc/rcS.d/` | had `S99autorun` | stock 4 files only |
| `/userconfig/repeater_boot.log` | stale | stale (hook never ran) |

So the write **did** persist on flash, but the bootloader chose the **other
firmware bank**, and the old `S99autorun` was gone from the active rootfs.
That is not a JFFS2 failure; it is dual-bank verified boot.

## 3. Partition and bank layout

`cat /proc/mtd` (same names on both banks):

```text
mtd0: 08000000 00020000 "whole flash"    (128 MiB)
mtd1: 00200000 00020000 "u-boot"         (2 MiB)
mtd2: 00400000 00020000 "others"         (4 MiB)
mtd3: 00400000 00020000 "parameter tags"
mtd4: 00400000 00020000 "wlan"
mtd5: 00800000 00020000 "usercfg"        -> /userconfig  (rw jffs2)
mtd6: 00400000 00020000 "middleware"     -> /usr/local/ct (rw jffs2)
mtd7: 02800000 00020000 "kernel0"        -> bank 0 (starts at 0x1a00000)
mtd8: 02800000 00020000 "kernel1"        -> bank 1 (starts at 0x4200000)
mtd9: 00a00000 00020000 "usercustom"     -> /usercustom  (rw jffs2)
mtd10: 027e0000 00020000 "rootfs"        -> active bank's rootfs
```

Useful offsets read from sysfs (bank 1 active):

```text
mtd5  /sys/class/mtd/mtd5/offset  = 0x0e00000
mtd6  /sys/class/mtd/mtd6/offset  = 0x1600000
mtd7  /sys/class/mtd/mtd7/offset  = 0x1a00000  size 0x2800000
mtd8  /sys/class/mtd/mtd8/offset  = 0x4200000  size 0x2800000
mtd9  /sys/class/mtd/mtd9/offset  = 0x6a00000
mtd10 /sys/class/mtd/mtd10/offset = 0x4220000  size 0x27e0000  (bank 1 active)
```

Each 0x2800000 bank = `0x20000` header/kernel block at the bank start +
`0x27e0000` rootfs. `mtd10` is an alias for the **active** bank's rootfs:

- bank 0 active: rootfs at `0x1a00000 + 0x20000 = 0x1a20000`
- bank 1 active: rootfs at `0x4200000 + 0x20000 = 0x4220000`

So `mtd7` offset and rootfs offset differ by `0x20000` under bank 0.

Other mounts: `/dev/root` is `jffs2 ro`; `/var` is tmpfs 30 MiB; `/mnt/usb1_1`
is the USB stick (vfat). `/etc/default/S01userconfig` mounts mtd5, mtd6, mtd4;
`S03usercustom` mounts mtd9; `S00tagparam` mounts mtd3.

Boot scripts (`/etc/init.d/rcS`) mount everything, run `/etc/rcS.d/S31emacs`,
`S40network`, `S43BSPDriver`, `S99modules`, then start `pc&`. There is no
autorun/user-script hook in `rcS`. The only `/userconfig`-based hooks seen in
`rcS` are:

- `/userconfig/sctypech` — if present, skips all rcS.d scripts and skips `pc&`
  (not useful; breaks boot).
- `/userconfig/ttyredir.cfg` — runs `redir -l 10 -f $iParm &` then deletes the
  file; not arbitrary command execution and one-shot.

Dead ends checked: `/usr/local/ct` (mtd6) and `/usercustom` (mtd9) are writable
but only referenced by the mount scripts and `/etc/ctadmin` (an ELF binary that
is not launched by any boot script or referenced by other rootfs binaries).
Grep across rootfs shows no other hooks.

## 4. U-Boot / verified-boot mechanics

The bootloader is in `mtd1`. Its raw image is on the USB backup as
`/mnt/usb1_1/f680_backup/mtd1_uboot.bin` (2 MiB; mirrors/backups also exist
locally from the session in `%TEMP%\opencode\usbpull`).

### 4.1 Binary basics

- Raw ARM U-Boot, load base **`0x47f00000`** (found by scanning for
  register-clean pointer values into the image: base `0x47f00000` gave ~2800
  string/data pointers vs 0 for 0x43e/0x43f/0x440 bases).
- U-Boot 2013.04 (Apr 14 2022 19:38:36); version string used in cmdline:
  `U-Boot V6.0.20P10N1 20220414200429`.
- Environment copy is at image offset `0x180000` (virtual `0x48080000`),
  a 128 KiB eraseblock. Variables include `bootcmd=setenv bootargs ...;
  bootm 0x44000000;`, `console=ttyAMA0,115200n8`, `memsize=128M`, and
  `versioninfo=U-Boot V6.0.20P10N1 20220414200429 <bank_base> <bank_idx>
  <state1> <state2>`.
  - On bank 0: `versioninfo=... 0x1a00000 0x0 0x8f 0x83`
  - On bank 1: `versioninfo=... 0x4200000 0x1 0x83 0x8f`
- `/proc/cmdline` is `bootargs` + `; ` + `versioninfo`. The trailing four
  tokens are the bank base, bank index, state of bank 0, state of bank 1.
- Disassembly method that worked: Capstone (`Cs(CS_ARCH_ARM,
  CS_MODE_ARM)`), scan aligned words for `ldr rX,[pc,#imm]`, dereference the
  literal pool value, and match it against string addresses. Find function
  starts by scanning backwards for `push {..., lr}`. Watch out for ARM jump
  tables in linear disassembly.

### 4.2 Key functions and strings

| Item | Address / file offset | Notes |
| :--- | :--- | :--- |
| `BootImageNum` string | `0x47f3147e` | parser key in `mtd2` "others" |
| `BootImageNum=0x00000001` | `0x47f3148b` | default/other value |
| `BootImageNum=%s,%ld` | `0x47f314b7` | debug print |
| `read other failed!` | `0x47f3146a` | parser error |
| `invalid kernel crc` / `invalid rootfs crc` | `0x47f3157c` / `0x47f315a3` | used by TFTP upgrade path, not normal boot verify |
| `get_BootImageNum`-like parser | `0x47f05410..0x47f055d4` | reads `/dev/mtd2`, scans for `BootImageNum=`, parses hex (0/1) |
| callers of parser | `0x47f057c0`, `0x47f05948`, `0x47f05ae8` (update/TFTP path), `0x47f060c0` (boot selector) | |
| image scan / search result builder | `0x47f05170..0x47f0540c` | scans every 0x20000 block for image header magic |
| boot selector / verifier | `0x47f05ff8..0x47f063cc` | chooses bank, checks CRC & RSA, falls back on failure |
| `0uImage`/boot args fixup | `0x47f063d0..0x47f068b0` | builds `versioninfo`, sets `bootcmd`, `saveenv` |
| caller of verifier | around `0x47f1151c..0x47f11548` | scan → verify → if result != -1 call fixup/boot |
| SHA-256 transform / hash wrapper | `0x47f03bf8` / `0x47f03fcc` | `0x3fcc(data, bit_len, out)`; `0x3e20` consumes 0x200 bits = 64 bytes per block |
| RSA verify helper | `0x47f03b94` → `0x47f03b50` → `0x47f03318` | args checked: 0x100/0x100/0x20; prints `RSA Verify OK`/`Verify error kernel%d ret %d`/`RSA Verify ERROR` |
| `paramtag` loading | `0x47f05ecc` | `fsloadfile 0x42000000 paramtag`, `GetTagParam(0x893,...)`, decode via 0x47f05e04, then RSA check |
| CRC32 table / compute | `0x47f0506c` / `0x47f04f54` | standard reflected CRC32 (matches Python `zlib.crc32`) |
| NAND read wrapper | `0x47f050f8`, `0x47f14df8` | reads flash blocks to `0x44000000` |

### 4.3 Image header format (per bank start, first 128 KiB eraseblock)

Magic at block start (4 words, little endian):

```text
+0x00: 0x99999999
+0x04: 0x44444444
+0x08: 0x55555555
+0x0c: 0xaaaaaaaa
+0x10: 0x00000100   (offset to header area = 0x100)
```

Header starts at block+`0x114`. It is 0xcc bytes long; CRC32 of those 0xcc
bytes is at header+`0xcc` (block+`0x1e0`). Other fields we decoded/used:

| Field (relative to header at block+0x114) | Bank 0 (block `0x1a00000`) | Bank 1 (block `0x4200000`) |
| :--- | :--- | :--- |
| payload length (`header+0x34`) | `0x14ffdc0` | `0x143fdc0` |
| payload CRC32 (`header+0x3c`) | `0x68818728` | `0xfb502765` |
| field `header+0x40` | `0` | `0` |
| header CRC32 (`header+0xcc`, block+0x1e0) | `0x2e2e8a42` | `0x049f77c4` |
| `header+0xe0` | `0` | `0` |
| `header+0xe4` | `0xffffffff` | `0xffffffff` |
| `header+0xe8` | `0xffffffff` | `0xffffffff` |
| version string in block | `ZTEGF680606MA` | `ZTEGF680604MA` |
| product string | `ZXHN ZTEGF680 UNI ZTEGF680606MA` | `ZXHN ZTEGF680 UNI ZTEGF680604MA` |
| date string | `20220414200429` | `20210419222432` |

Other confirmed fields: block+`0x14..0x113` is a 256-byte signature/blob area
(header CRC does not cover it; RSA verification uses it with paramtag); block
contains ASCII version/date strings around `0x124`/`0x180`/`0x1e4`.

### 4.4 Scan / result struct and selection logic

`0x47f05170` scans the whole flash in `0x20000` steps, reads each block to
`0x44000000`, and checks the magic above. On a valid header CRC it appends an
entry. Result struct (`0x47f45b28`):

```text
result+0x00 : u32 count
result+0x04 : entry0.flags (u16), entry0.status (u16), entry0.addr (u32), entry0.length (u32)  [12 bytes]
result+0x10 : entry1 ... (same 12 bytes)
```

- `entry.addr = block_offset + 0x140` ("search->result[%d].entry"; printed by U-Boot).
- `entry.length = align16(0x100 + header.payload_len + 0x140)`
  → `0x1500000` for bank 0, `0x1440000` for bank 1.
- Entry flags from header fields:
  - bit `0x80` set (valid); `0x01` if `header+0xe4 == -1`;
    `0x10` if `header+0xe8 != -1`; `0x02` if `header+0xe0 == 0`.
  - Both real banks have `0x83` (`0x80|0x01|0x02`) before boot selection.

`0x47f05ff8(result)` picks a bank:

1. Derive a default chosen index from flags (`0x82`/`0x02` bits); both banks
   qualify equally, so it next consults `get_BootImageNum()`.
2. `BootImageNum` (from `mtd2` "others"): if its entry has bit `0x02`
   (both do), choose `BootImageNum`; otherwise prefer whichever bank has
   bit `0x02`.
3. Verify the chosen entry:
   - load the entry from flash to `0x44000000` (`0x47f14df8` path; uses
     header offsets and `gd` board info to compute read offset), check the
     header magic again inside that buffer;
   - CRC32 the payload (`0x44000240`, length `header+0x34`) and compare to
     `header+0x3c` (`0x47f04f54`); mismatch prints
     `vmlinuz crc error 0x%08x` and marks the bank failed;
   - RSA/SHA-256 verify: SHA-256 covers the region from `bank+0x114` to
     `bank+entry.length` (length = `entry.length - 0x114`; for bank 0,
     `0x14ffeec` bytes). The code passes this as a **bit length** to
     `0x3fcc` (`len << 3`) because `0x3e20` consumes 0x200 bits/64 bytes per
     loop. Result is checked against the RSA-2048 signature/tag from
     `/tagparam/paramtag` (`GetTagParam(0x893)`), printing `RSA Verify OK` on
     success.
4. If verification fails and there are 2 entries, the selector flips to the
   other bank once and retries; if both fail it reports
   `no version available, pls downver!` / reset path.

**Consequence:** you cannot fix a rootfs change by only recomputing CRC32.
The SHA-256/RSA signature covers the header (including the CRC fields) and
the whole first `entry.length` bytes of the bank. Treat `bank+0..0x1500000`
(bank 0) as immutable signed data.

### 4.5 Confirmed CRC algebra

For the original bank 0 backup, with `H` = first 128 KiB block of mtd7 and
`R` = raw bank-0 rootfs (`0x27e0000` bytes):

```python
import struct, zlib
hdr = H[0x114:0x114 + 0xcc]
assert zlib.crc32(hdr) & 0xffffffff == 0x2e2e8a42          # header CRC
length = struct.unpack_from('<I', H, 0x114 + 0x34)[0]      # 0x14ffdc0
payload = H[0x240:0x20000] + R[:length - (0x20000 - 0x240)]
assert len(payload) == length
assert zlib.crc32(payload) & 0xffffffff == 0x68818728      # payload CRC
```

The payload region ends at bank+`0x1500000`. The verified part of the rootfs
(which starts at bank+`0x20000`) is therefore the first **`0x14e0000`** bytes.

### 4.6 What `/proc/cmdline` and `/proc/csp/versionstates` mean

Bank 1 active output:

```text
baseaddress    : 0x4200000
current        : 1
version1states : 0x83
version2states : 0x8f
Index   Running Latest  CRC     Integrality     Type
0        N       Y       N       Y              Upg
1        Y       Y       Y       Y              Upg
```

- state `0x83` = non-running/other bank (valid header, not selected).
- state `0x8f` = current bank after selection/verification (`0x83 | 0x0c`;
  Running/CRC bits).
- Earlier bank 0 boot had `... 0x1a00000 0x0 0x8f 0x83`, so bank 0 was current
  and state `0x8f`; `/proc/csp/versionstates` is generated from the cmdline
  `versioninfo` values.

### 4.7 `mtd2` "others" bank selector

First 512 bytes of `/dev/mtd2` are an ASCII config line (redacted):

```text
BootImageNum=0x00000000,DownloadState=0x00000003,LastBooting=0x00000000,
O7State=0x00000000,USERNAME=...,USERPASSWD=...,STARTFROMBURN=0x00000000,
Image1Status=0xffffffff,Image0Status=0xffffffff,...
```

Read it without dumping secrets:

```sh
/sbin/mtd_debug read /dev/mtd2 0 0x200 /var/tmp/m2.bin
grep -a -o 'BootImageNum=0x[0-9a-fA-F]*' /var/tmp/m2.bin
rm -f /var/tmp/m2.bin
```

Observed states:

- USB backup from Sep 2026 (bank 0 in use): `BootImageNum=0x00000000`,
  `LastBooting=0x00000000`.
- After U-Boot fell back to bank 1: `BootImageNum=0x00000001`,
  `LastBooting=0x00000001`. (Whether U-Boot or early userspace updates these
  was not isolated; treat values as observed.)
- `upgradetest switchver` on bank 1 sets `BootImageNum=0x00000000` and prints
  `Please reboot ONT to change software version.`; after reboot U-Boot picks
  bank 0.
- `upgradetest switchver` on bank 0 is broken on this build: it prints
  `upgradetest: symbol 'AES_set_decrypt_key': can't resolve symbol` /
  `Load /lib/libpdtcmapi.so failed!` and returns 0 while `BootImageNum` stays
  `0`. Do not rely on it to move from bank 0 to bank 1. The persistence
  installer instead relies on U-Boot's automatic fallback: the filler
  intentionally invalidates bank 0's verified prefix, so the next reboot tries
  bank 0, fails CRC/RSA, and boots bank 1. (On bank 1 `switchver` works for
  the return trip.)

`upgradetest getver` output:

```text
region:0, version num:ZTEGF680606MA,version date:20220414200429
region:1, version num:ZTEGF680604MA,version date:20210419222432
success!
```

`upgradetest` also supports `gdefconf`, `sdefconf`, `sfactoryconf`, `setsyn`,
`setoverclock`, `closeoverclock`, `serial`, `tempget` (not needed here).
`fw_flashing`, `syn_version` contain the same `versionstates`/`kernel0/1`
concepts and `/dev/mtd2` profile writers, but were not used.

## 5. Rootfs / JFFS2 layout and the actual persistence installation

### 5.1 Original JFFS2 map (bank 0)

Raw pre-persist rootfs backup (`mtd10` when bank 0 active; 41,811,968 bytes =
319 x 128 KiB blocks):

- Blocks `0x0..0x14c0000` (167 blocks) are used.
- Block `0x14c0000` is the last used block; its data ends at block offset
  `0x1406b` (next JFFS2 page boundary is block offset `0x14800` = absolute
  rootfs offset `0x14d4800`). Free tail = `0x14800..0x20000` (~46 KiB).
- Blocks `0x14e0000..0x27e0000` (152 blocks) are all `0xff` (free).
- Verified prefix ends at rootfs offset `0x14e0000`. So the free tail of block
  `0x14c0000` is the **last** safe-to-lose verified area; blocks from
  `0x14e0000` onward are outside the signature/CRC.

`mtd10` (block device) read while mounted gave `Input/output error` after
8.4 MiB. Use the char device with `mtd_debug read /dev/mtd10 0 0x27e0000
<dest>` for a complete raw backup.

### 5.2 First failed attempt (evidence)

Writing `/etc/rcS.d/S99autorun` directly changed rootfs offsets
`0x14d4800..0x14d4fff` (one 2 KiB JFFS2 page in block `0x14c0000`). Diffing
the post-write 0x14e0000-byte prefix against backup:

```text
changed rootfs block: 0x14c0000
diff count: 2041 bytes, range 0x14d4800..0x14d4fff
payload CRC expected 0x68818728, after write 0x28f1ae9d
```

That broke CRC → U-Boot rejected bank 0 → bank 1 fallback. Key rule: any
normal JFFS2 write on a freshly-original rootfs first lands in the verified
block `0x14c0000`.

### 5.3 Successful install (what is actually on the router now)

On bank 0 (verified active):

1. `mount -o remount,rw /`
2. Fill the verified block's JFFS2 tail with a compressible file:
   `cp /etc/ctadmin /etc/rcS.d/.fill` (134,237 bytes; JFFS2 compressed it into
   the ~46 KiB free pages, filling block `0x14c0000` to the end).
3. Create the hook:

   ```sh
   echo '#!/bin/sh' > /etc/rcS.d/S99autorun
   echo '( sleep 25; /userconfig/repeater_up.sh ) >/userconfig/repeater_boot.log 2>&1 &' >> /etc/rcS.d/S99autorun
   echo 'exit 0' >> /etc/rcS.d/S99autorun
   chmod 755 /etc/rcS.d/S99autorun
   ```

   Because the write buffer moved on, its JFFS2 nodes were written to rootfs
   block **`0x2180000`** (outside the verified prefix; mtd7 offset `0x21a0000`,
   flash `0x3ba0000`).
4. `sync; mount -o remount,ro /; sync`
5. Reboot → U-Boot rejected bank 0 (filler changed the verified prefix) and
   booted bank 1; `BootImageNum` became 1.
6. From bank 1, raw-restore **only** rootfs block `0x14c0000..0x14e0000`
   (mtd7 offset `0x14e0000`, length `0x20000`) from the pre-persist backup.
   `after_restore == backup[0x14c0000:0x14e0000]` verified byte-for-byte.
   Full-rootfs diff now showed only block `0x2180000` changed, containing
   `S99autorun` dirent at offset `0x2183a60` and script body at `0x2183ab0`.
7. On bank 1: `upgradetest switchver` (sets `BootImageNum=0`), then reboot.
8. U-Boot verified bank 0 (CRC/RSA pass — prefix original again), booted it;
   JFFS2 mounted original prefix + extra nodes in block `0x2180000`, exposing
   `/etc/rcS.d/S99autorun`. `rcS` ran it → `repeater_up.sh` → automatic
   repeater. Verified across **two** cold boots, client HTTP 200 both times.

### 5.4 Raw block helper (`src/build_flashblock.py`)

The stock `/sbin/mtd_debug` is stripped down: only `info <device>` and
`read <device> <offset> <len> <dest>` exist; no write/erase. No `dd` or
`flash_eraseall`. To restore a block we build a 17 KB static ARM EABI5 helper
with Keystone (`pip install keystone-engine`; 0.9.2 used):

```sh
python src/build_flashblock.py flashblock
# usage: flashblock DEV HEX_OFF HEX_LEN SRC
```

Details that cost time:

- ELF: ET_EXEC ARM, entry `0x10000 + 0x100`, single RWX PT_LOAD, static; same
  builder pattern as `src/build_kmemtool.py`.
- Syscalls (ARM EABI): `open=5`, `read=3`, `write=4`, `close=6`, `ioctl=54`,
  `_llseek=140`, `fsync=118`, `exit=1`.
- **MEMERASE is `0x40084d02`** (`_IOW('M', 2, struct erase_info_user {u32
  start; u32 length;})`). Plain `2` is wrong. `ldr r1,=0x40084d02` failed in
  Keystone with `out of range pc-relative fixup`; use `movw/movt`.
- Operation: open dev O_RDWR, open SRC O_RDONLY, ioctl MEMERASE(start=off,
  length=len), `_llseek` dev to off, read SRC in 0x4000 chunks, write loop,
  `fsync`. Exit codes: 1 dev open, 2 src open, 3 erase ioctl, 4 lseek,
  5 read, 6 write; 0 ok.
- Tested safely before real use on the inactive bank's last free rootfs
  eraseblock (`/dev/mtd7` offset `0x27e0000`, 0x20000 bytes, originally all
  `0xff`): wrote a deterministic pattern, read it back with `mtd_debug read`
  and compared over curl; wrote the original all-0xff block back and compared.
  Always do this test on a scratch block before a real restore.

Typical restore command while **bank 1 is active** (bank 0 inactive):

```sh
# serve flashblock + orig_block_14c0000.bin from laptop, then:
curl -s -o /var/tmp/flashblock http://192.168.1.2:8125/serve/flashblock
chmod +x /var/tmp/flashblock
curl -s -o /var/tmp/orig_block.bin http://192.168.1.2:8125/serve/orig_block_14c0000.bin
/var/tmp/flashblock /dev/mtd7 0x14e0000 0x20000 /var/tmp/orig_block.bin; echo rc=$?
# read back and verify against backup:
/sbin/mtd_debug read /dev/mtd7 0x14e0000 0x20000 /var/tmp/after.bin
```

Never write raw MTD while the target bank is the active/mounted rootfs.

## 6. Current state / backups

As of 2026-12-24 after the work:

- Active bank: **bank 0** (`0x1a00000`, `ZTEGF680606MA`, cmdline
  `... 0x1a00000 0x0 0x8f 0x83`), `BootImageNum=0`.
- `/etc/rcS.d/S99autorun` exists (96 bytes, mode 755), backed by JFFS2 nodes
  in rootfs block `0x2180000` outside the verified prefix.
- Bank 0 verified prefix (`rootfs[0:0x14e0000]`) is byte-identical to the
  pre-persist backup. Bank 1 was never modified.
- Repeater comes up automatically: boot log starts ~30 s after boot,
  `repeater_up.sh` patches `cg`, associates EAP, gets DHCP, starts watchdog;
  client internet works.
- Backups on the router USB stick (`/mnt/usb1_1/f680_backup/`):
  - `mtd10_rootfs_pre_persist.bin` — raw bank-0 rootfs before any writes
    (41,811,968 bytes; taken via `mtd_debug read /dev/mtd10 0 0x27e0000`).
  - `mtd1_uboot.bin`, `mtd2_others.bin`, `mtd3_paramtag.bin`,
    `mtd4_wlan.bin`, `mtd0_whole_flash.bin` — earlier backups (mtd2/mtd0 may
    be from Sep 2026 state, i.e. bank 0/BootImageNum=0).
  - Session also copied raw backups/dumps locally under
    `%TEMP%\opencode\usbpull\` (ephemeral; don't rely on it surviving).

Useful check commands:

```sh
cat /proc/cmdline
cat /proc/csp/versionstates
upgradetest getver
ls -la /etc/rcS.d/
sed -n '1,15p' /userconfig/repeater_boot.log
grep -E 'repeater_up start|association M4|udhcpc: ACK|repeater_up done' /userconfig/repeater_boot.log
```

## 7. Tooling / workflow gotchas for future agents

- **Laptop needs internet; router Wi-Fi may not have any.** The laptop's main
  Wi-Fi profile auto-reconnects to the internet network when the router has no
  internet/rebooted, which silently breaks a telnet session and tool calls.
  What worked: run router work as a **one-shot local script** that
  temporarily sets the main profile manual (`netsh wlan set profileparameter
  name="<internet-profile>" connectionmode=manual`), connects to the F680
  SSID (`netsh wlan connect name="random"` on this unit), waits for
  192.168.1.1, runs all router commands, then reconnects to the internet
  profile, restores `connectionmode=auto`, and verifies `curl` 200. Keep the
  offline window short. Wi-Fi can flap mid-session; retry/reconnect telnet per
  command (see the pattern used in the session).
- **Router 2.4 GHz SSID** on this unit was `random`; laptop got
  `192.168.1.2`, router is `192.168.1.1`. Laptop was not reachable on router
  LAN while on the internet network.
- **Telnet (`zxtds`)**: port 23 root shell; cached dynamic admin creds live at
  `%TEMP%\f680_telnet_creds.txt` (format `user pass`). After every reboot the
  cached creds failed; factory unlock via `tools/zte_factorymode.
  unlock_factory_telnet("192.168.1.1", 80, users=DEFAULT_USERS,
  passwords=DEFAULT_PASSWORDS)` succeeded (default `factorymode`/`nE%jA@5b`
  etc.) and yields fresh creds. FactoryMode is rate-limited; don't hammer it.
- **File transfer**: no good netcat/dd; router has `/bin/curl` 7.59 and
  `/usr/bin/wget`. A tiny Python HTTP server on the laptop (`0.0.0.0:8125`)
  supporting GET (serve files from a local `usbpull` tree) and PUT (save
  uploads) was used:
  - download to router: `curl -s -o /var/tmp/x http://192.168.1.2:8125/serve/x`
  - upload from router: `curl -s -T /var/tmp/x http://192.168.1.2:8125/bank1/x`
  - start the server detached (`Start-Process python ... -WindowStyle Hidden`)
    so it survives shell/network blips.
- **Busybox is minimal**: no `md5sum`/`sha256sum`, `dd`, `tar`, `head`,
  `tail`, `tr`, `sort`, `find`, `gzip`; it does have `awk`, `sed`, `grep -a
  -o`, `hexdump`, `mtd_debug` (read-only), `curl` in /bin. Use `/bin/sh`
  syntax only; `for` loops can work in scripts on router but keep telnet
  command lines simple; long sessions drop.
- **Rebooting from a one-shot script**: backgrounding `( sleep 1; reboot ) &`
  inside a telnet session does NOT reboot (the job dies when the session
  closes). Send foreground `sync; reboot` and close the socket after ~1 s;
  then wait ~50-80 s before reconnecting. After bank switch, telnet creds must
  be re-unlocked.
- **Do not use the USB `bold-fermi` scripts/reports** as truth; they are old
  and wrong about the loader.
- **`/userconfig` remains the runtime home** (`repeater_up.sh`,
  `upstream.conf`, `udhcpc`, `eap_ttls`, logs). `/etc/rcS.d/S99autorun` only
  starts `/userconfig/repeater_up.sh`; keep it that way. Do not write rootfs
  in normal operation; rootfs must stay read-only to keep the signed prefix
  intact.

## 8. Automated `--persist` installer (`tools/persist.py`)

The manual procedure above is implemented by `tools/persist.py` and wired into
`tools/onboard.py` as `--persist`:

```sh
./start-repeater.sh --ip <ROUTER_IP> --persist   # persist-only if onboarded
./start-repeater.sh --ip <ROUTER_IP> ... --persist  # onboarding + persist
```

`--persist` is rejected together with `--scan-only` or `--restore`. With no
onboarding flags on an onboarded router it skips Wi-Fi onboarding and only
runs persistence. On a fresh router (no `/userconfig/repeater_up.sh` /
`upstream.conf`) it falls through to normal onboarding and runs persistence at
the end.

### 8.1 Flow and safety invariants

1. **Preconditions (read-only):** active cmdline must be bank 0
   (`0x1a00000`, index 0) and `softVersion == ZTEGF680606MA`; `/bin/curl`,
   `/sbin/mtd_debug`, `/bin/upgradetest`, `/usr/bin/wget` must exist;
   `/userconfig` onboarding files must exist; `verify_repeater.sh` must be
   `STATUS: OK`; rootfs free >= 2048 KiB and `/var` tmpfs free >= 8192 KiB.
2. **Idempotency:** if `/etc/rcS.d/S99autorun` exists with size/content equal
   to `payload/autorun.sh` and `verify_repeater.sh` is OK, prints
   `already installed` and exits without writes.
3. **MTD/header validation:** read sysfs mtd7 offset (`0x1a00000`), mtd10
   offset (`0x1a20000`) and size (`0x27e0000`); read bank0/bank1 header blocks
   (128 KiB each) from `/dev/mtd7`/`/dev/mtd8`, validate magic + header CRC32,
   require exact versions/dates/payload lengths for `ZTEGF680606MA` build
   `20220414200429` and fallback `ZTEGF680604MA` build `20210419222432`.
4. **Full raw backup + CRC checks:** read all `0x27e0000` bytes of `/dev/mtd10`
   in 4 MiB chunks via `mtd_debug read` + router `curl -T` uploads (PUT) to
   the laptop HTTP server; save to `field_logs/mtd10_before_persist_*.bin`;
   require `zlib.crc32(block0[0x240:0x20000] + rootfs[:0x14e0000]) ==
   header0.payload_crc` and the stock JFFS2 layout (verified blocks non-free,
   unverified tail all `0xff`). Also read/validate bank 1 payload CRC
   (`0x1420000` bytes from `/dev/mtd8` offset `0x20000`).
5. **Hook write:** send 300 KiB `secrets.token_bytes` (incompressible by
   JFFS2) + exact `payload/autorun.sh` bytes to `/var/tmp`, then in one shell
   command remount `/` rw, `cp` to `/etc/rcS.d/.fill` and
   `/etc/rcS.d/S99autorun`, `chmod 755`, `sync`, remount ro. Local copies from
   tmpfs avoid network writes during the critical section.
6. **Post-write verification:** read the full 0x14e0000 prefix from
   `/dev/mtd10`; require zero `S99autorun` bytes inside it, find `S99autorun`
   in the unverified tail (searched in 2 MiB windows), record every changed
   verified-prefix block (expected only the last verified block
   `0x14c0000`).
7. **Bank 1 fallback + raw restore:** attempts `upgradetest switchver` (on
   bank 0 it no-ops with a warning; the intentionally broken prefix CRC forces
   U-Boot fallback to bank 1), foreground `sync; reboot`, wait for ports down
   then back up, re-unlock via FactoryMode (cached telnet creds do not survive
   reboot), verify cmdline bank 1. Upload `payload/flashblock` to `/var/tmp`,
   for each changed block
   upload the original 128 KiB block from backup, run
   `flashblock /dev/mtd7 0x<0x20000 + rootfs_off> 0x20000 ...`, read back
   with `mtd_debug read` and compare byte-for-byte.
8. **Return to bank 0 + verify:** `upgradetest switchver` (read back
   `BootImageNum=0` via `mtd_debug read /dev/mtd2`), reboot, re-unlock, verify
   bank 0, verify hook size/content via marker-delimited `cat`, then poll
   `verify_repeater.sh` up to 160 s for `STATUS: OK` (boot log evidence
   printed on success). Failure messages include the backup path and state.

### 8.2 Implementation gotchas discovered while automating

- `onboard.clean_cmd_output` strips a leading `#` from command output (it
  treats a legitimate first-line `#!/bin/sh` as a shell prompt). Hook content
  comparisons wrap `cat` with `echo __FILE_BEGIN__; cat ...; echo
  __FILE_END__` (`_read_remote_text`).
- `tn.cmd` can leave trailing `/ # echo __END_...__` noise; parsers used for
  cmdline/softVersion/hook content call `strip_telnet_junk` /
  `parse_soft_version` / line-based `parse_cmdline_bank`.
- `$?__` markers like `echo __RW=$?__` do print `__RW=0__` on the router ash;
  PowerShell inline test harnesses expand `$?` to `True` before Python sees
  it — don't debug markers from double-quoted PowerShell here-strings.
- `onboard`'s `Telnet`/`Parser` output buffers and `clean_cmd_output` were
  kept unchanged; persistence-specific cleaning lives in `tools/persist.py`.
- HTTP upload from router uses `/bin/curl -T` PUT to a local
  `PersistHandler` route `/upload/<token>`; GET downloads use one-shot routes
  `/f/<token>` with `/usr/bin/wget -q -O`.
- After each reboot `local_ip(ip)` is recomputed (laptop DHCP may change) and
  `/var/tmp` is cleared, so `flashblock` must be re-uploaded on bank 1.
- Backgrounded `( sleep 1; reboot ) &` dies with the telnet session; send
  foreground `sync; reboot`, then wait for ports to actually go DOWN before
  waiting for them to come back up (otherwise the first check races the
  shutdown).
- `payload/flashblock` is built from `src/build_flashblock.py` (Keystone) and
  listed in `tools/checksums.txt`; `payload/README.md`'s checksum must also
  stay updated because it is verified by Layer A.
- `/sys/class/mtd/mtdN/offset` and `size` print **decimal** integers, not
  `0x...`; parse both forms defensively.
- Verification of this harness on the live test unit:
  - idempotent `--persist` run on the already-persisted router passed;
  - 21 MiB chunked router→laptop upload of bank 1 payload matched its header
    CRC32 (`0xfb502765`);
  - `persist_send_bytes` uploaded and executed `payload/flashblock` from
    `/var/tmp` successfully;
  - a full fresh `--persist` run on hardware (after restoring the original
    hook-free bank 0 rootfs) exited `0` with client `INTERNET=200`: backup
    41,811,968 bytes, bank 1 payload CRC verified, hook nodes placed in rootfs
    block `0x2140000`, changed verified block `0x14c0000` restored and
    readback-verified on bank 1, immediate bank 0 return (switchver worked),
    `/etc/rcS.d/S99autorun` present after boot, automatic bring-up passed
    `verify_repeater.sh` with `STATUS: OK` and `repeater_up done`;
  - unit tests cover header parsing, CRC, layout, block diff, HTTP GET/PUT and
    telnet-noise stripping.
- Note: hook block offset varies with the random filler allocation
  (`0x2140000` on the fresh automated run vs `0x2180000` in the earlier manual
  run); the installer discovers it dynamically and only requires it to be
  outside the verified prefix.
