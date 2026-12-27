# ZTE ZXHN F680 V6.0 (ZX279128) — Hardware, Kernel ABI & OpenWrt Porting Notes

> **Audience:** Developers and AI agents porting **OpenWrt** or building out-of-tree kernel modules / bootloaders for the **ZTE ZXHN F680 V6.0** (`ZTEGF680606MA`, Linux 4.1.25).
> Everything below was verified directly on live hardware, from decompressed `0uImage` (`vmlinux`), stock kernel modules (`mt7603e_ap.ko`, `mt7615_ap.ko`), and `cspd` disassembly.

---

## 1. SoC, Memory Map & Kernel Baseline

| Property | Verified Value |
| :--- | :--- |
| SoC | ZTE **ZX279128** (dual-core ARMv7 Cortex-A9, SMP, little-endian) |
| RAM | `128 MiB` (`mem=128M`), `CONFIG_ZX_RESERVE_MEM=y` (`25 MiB` reserved for PON/TM/IDM) |
| Kernel | `Linux version 4.1.25 (@6b33a3758444) (gcc version 4.9.3 (GCC)) #56 SMP Thu Apr 14 19:40:41 CST 2022` |
| Vermagic | `4.1.25 SMP mod_unload ARMv7 ` (trailing space matters) |
| Memory Split | `CONFIG_VMSPLIT_3G=y`, `CONFIG_PAGE_OFFSET=0xC0000000`, `CONFIG_PHYS_OFFSET=0x40000000` |
| Virt-to-Phys | `phys = virt - 0x80000000` (`ARCH_PFN_OFFSET = 0x40000`, `CONFIG_FLATMEM=y`, `# CONFIG_ARM_PATCH_PHYS_VIRT is not set`) |
| Cache / Slab | `CONFIG_ARM_L1_CACHE_SHIFT=5` (32 B cacheline), `CONFIG_SLUB=y`, `CONFIG_SLUB_DEBUG=y`, `CONFIG_SLABINFO=y` |
| Preemption | `CONFIG_PREEMPT_NONE=y` |
| DMA / CMA | `CONFIG_CMA=y`, **`# CONFIG_DMA_CMA is not set`**, `CONFIG_ARM_DMA_MEM_BUFFERABLE=y`, `CONFIG_NEED_DMA_MAP_STATE=y` |
| Kernel Text | `_text = 0xc0008000`, `_stext = 0xc00081c0` (exact offset in decompressed `0uImage`: `file_off = vaddr - 0xc0008000`) |
| Console / Panic | `console=ttyAMA0,115200n8` (PL011 UART, IRQ 18), `panic_on_oops=1`, `panic=2` |
| `/dev/kmem` | `CONFIG_DEVKMEM=y` enabled in stock kernel |
| Routing / Netfilter | `CONFIG_IP_ADVANCED_ROUTER=y`, `CONFIG_IP_MULTIPLE_TABLES=y`, `CONFIG_IP_ROUTE_MULTIPATH=y`, `CONFIG_NF_CONNTRACK_MARK=y`, `CONFIG_NETFILTER_XT_TARGET_MARK=y`, **`# CONFIG_NETFILTER_XT_CONNMARK is not set`**, **`# CONFIG_NETFILTER_XT_MATCH_STATISTIC is not set`** |
| Userland ABI | ARMv7 **soft-float** (`EF_ARM_ABI_FLOAT_SOFT`, ELF flags `0x5000200`, `armv7-unknown-linux-musleabi` static binaries work out of the box) |

---

## 2. PCIe Topology & Critical ZX279128 Hardware Quirks

### 2.1 PCIe Devices & Interrupts
| Bus Address | Vendor:Device | Subsystem | Chip | Shared IRQ | Stock Driver |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0000:00:00.0` | `0x14c3:0x7603` | `0x14c3:0x7603` | MediaTek MT7603E (2.4 GHz 2x2) | **IRQ 27** (`GIC 73 Level`, shared with `pcie`) | `mt7603e_ap.ko` (`wlan0..3`, custom adds `apclii0`) |
| `0000:01:00.0` | `0x14c3:0x7615` | `0x7615:0x14c3` | MediaTek MT7615E (5 GHz 4x4) | **IRQ 28** (`GIC 96 Level`, shared with `pcie`) | `mt7615_ap.ko` (`wlan4..7`, `apcli0`) |

> Note: Stock `mt7603e_ap.ko` also lists PCI vendor alias `0x1400:0x7603` alongside `0x14c3:0x7603`. Both radios MUST register interrupts with `IRQF_SHARED` (`0x80`).

### 2.2 CRITICAL ERRATUM #1: PCIe MMIO Read Serialization (`fixed_pci_read_u32`)
On the ZX279128 SoC, both PCIe root ports share controller flush/configuration logic (`vmlinux` `0xc0014ddc` / `0xc0014e2c`, polling `[pcie_base + 0x730] & 1`) protected by a global kernel spinlock at `0xc0710e58`.
- **Both** stock `mt7603e_ap.ko` (693 call sites) and stock `mt7615_ap.ko` wrap **every single PCIe MMIO read** in the exported ZTE kernel symbol `fixed_pci_read_u32(int bus, const volatile void __iomem *addr)` (`0xc0014dac`):
  ```c
  u32 fixed_pci_read_u32(int bus, const volatile void __iomem *addr) {
      unsigned long flags;
      u32 val;
      spin_lock_irqsave(&zx_pcie_lock, flags); // 0xc0710e58
      val = *(const volatile u32 *)addr;
      spin_unlock_irqrestore(&zx_pcie_lock, flags);
      return val;
  }
  ```
- **Failure mode when omitted:** Bare `readl()` from `mt7603e_ap.ko` races with ZX279128 PCIe bridge access / `mt7615_ap.ko` on the second core and hangs or aborts the router during boot/bring-up.
- **OpenWrt implication:** If porting mainline `mt76` (`mt7603e` + `mt7615e`) to ZX279128, check the ZX279128 PCIe root complex driver carefully — concurrent MMIO reads across both PCIe slots or PCIe config cycles may require spinlock serialization around `readl()` / PCIe config ops just like ZTE's `fixed_pci_read_u32`!

### 2.3 CRITICAL ERRATUM #2: Hardware-Coherent PCIe DMA & 256 KiB Atomic Pool Limit
- The ZX279128 PCIe DMA engine is **hardware cache-coherent**.
- Stock `mt7603e_ap.ko` and `mt7615_ap.ko` call `arch_setup_dma_ops(&pdev->dev, 0, 0, NULL, true)` (`0xc0011ad4`) immediately after `pci_enable_device(pdev)`, setting `dev->archdata.dma_ops = &arm_coherent_dma_ops` (`0xc06dc2e4`) and `dev->archdata.dma_coherent = 1`.
- Furthermore, `# CONFIG_DMA_CMA is not set` in the stock kernel, leaving ARM's default non-coherent `atomic_pool` at only **256 KiB**.
- **Failure mode when omitted:** Calling `pci_alloc_consistent(..., GFP_ATOMIC)` (`arm_dma_alloc`) without coherent DMA ops exhausts the 256 KiB atomic pool during `RTMPAllocTxRxRingMemory` (~320+ KiB of TX/RX descriptor rings + FirstTxBuffers) and fails/panics on `ifconfig wlan0 up`.
- Stock `mt7603e_ap.ko` allocates descriptor rings and FirstTxBuffers via `kmalloc(max(len, 32), GFP_ATOMIC | __GFP_ZERO)` + `virt_to_phys(va)` (`va - 0x80000000`), frees with `kfree()`, and implements `linux_pci_map_single` as `virt_to_phys(ptr)` with a no-op unmap.
- **OpenWrt implication:** In your ZX279128 Device Tree, mark the PCIe controller nodes **`dma-coherent;`** so mainline Linux automatically binds `arm_coherent_dma_ops` to both `mt7603e` and `mt7615e`!

### 2.4 EEPROM / Calibration Data (`/wlan` = `mtd4`)
- `/wlan/caldata` (`512` bytes, mode `0000` on JFFS2 — readable by root) is the MT7603E 2.4 GHz EEPROM calibration blob (`E2pAccessMode=2`, `BIN_FILE_PATH="/wlan/caldata"`).
- `/wlan/caldata5g` (`57,344` bytes) is the MT7615E 5 GHz calibration blob.
- `/wlan/paramtag` (`1,012` bytes) holds factory identity / RSA signature verification metadata used by U-Boot.
- **OpenWrt implication:** **NEVER erase `mtd4` (`/wlan`) or `mtd3` (`/tagparam`)!** Mainline `mt76` can load `caldata` / `caldata5g` directly via `mediatek,mtd-eeprom` or userspace `request_firmware` (`caldata` -> `/lib/firmware/`).

---

## 3. ZTE Custom Linux 4.1.25 Kernel ABI (For Out-of-Tree Modules)

ZTE patched mainline Linux 4.1.25 core networking structs to add CSP/IDM zero-copy fields (`CONFIG_ZX_NET_ZERO_COPY=y`). Any module compiled against vanilla 4.1.25 headers **will silently corrupt memory and panic** unless these exact offsets match:

| Struct | Field | Mainline 4.1.25 | ZTE F680 4.1.25 | Verified From |
| :--- | :--- | :--- | :--- | :--- |
| `struct sk_buff` | `dev` | `0x14` | **`0x18`** (+4 pad after `sk`) | `vmlinux` `__netdev_alloc_skb` + stock `mt7603e_ap.ko` |
| `struct sk_buff` | `cb` | `0x18` | **`0x20`** (+4 pad after `dev`) | stock `mt7603e_ap.ko` |
| `struct sk_buff` | `len` / `data_len` / `cloned` | `0x5c`/`0x60`/`0x6a` | **`0x64` / `0x68` / `0x72`** | stock `mt7603e_ap.ko` |
| `struct sk_buff` | `protocol` | `0x98` | **`0xbc`** (+28B pad before `protocol`) | stock `mt7603e_ap.ko` |
| `struct sk_buff` | `tail` / `end` / `head` / `data` | `0xa0..0xac` | **`0xd4` / `0xd8` / `0xdc` / `0xe0`** (+16B pad before `tail`) | `vmlinux` `__netdev_alloc_skb` (`0xc032cff0`) |
| `skb_shared_info` | `dataref` | `+0x20` | **`+0x20`** | stock `mt7603e_ap.ko` |
| `struct net_device` | `base_addr` / `irq` | `0x24` / `0x28` | **`0x24` / `0x28`** | stock `rt_pci_probe` (`0x876e0`) |
| `struct net_device` | `netdev_ops` / `ethtool_ops` | `0x12c` / `0x130` | **`0x12c` / `0x130`** | stock `RtmpOSNetDevAttach` (`0xb8e7c`) |
| `struct net_device` | `type` | `0x14c` | **`0x150`** (+4B pad after `mtu`) | stock `mt7603e_ap.ko` |
| `struct net_device` | `addr_len` / `dev_addr` / `_tx` | `0x175`/`0x1d8`/`0x23c` | **`0x179` / `0x1dc` / `0x240`** | stock `RtmpOSNetDevAttach` |
| `struct net_device` | `sizeof` / `netdev_priv()` | `0x420` | **`0x460`** (+60B tail pad) | stock `RtmpOSNetDevAttach` (`+0x468` = priv+8) |
| `struct device` | `dma_pfn_offset` / `archdata.dma_ops` / `dma_coherent` | `0x90`/`0xa4`/`0xa8` | **`0x90` / `0xa4` / `0xa8`** (matches mainline) | `vmlinux` `arch_setup_dma_ops` (`0xc0011ad4`) |
| `struct pci_driver` | `sizeof` | `0x7c` | **`0x7c`** (matches mainline) | stock `rt_pci_driver` |
| `struct module` | `sizeof` | `0x150` | **`0x150`** (matches mainline) | `.gnu.linkonce.this_module` |
| `KERNEL_DS` | `addr_limit` | `0x00000000` | **`0x00000000`** | stock `RtmpOSFSInfoChange` (`0xb8260`) |

All 3 kernel-header patches (`arch/arm/include/asm/uaccess.h` UAL `sbcscc`, `include/linux/skbuff.h`, `include/linux/netdevice.h`) live in [`research/mt7603_24g/patches/linux_4.1.25_headers.patch`](../research/mt7603_24g/patches/linux_4.1.25_headers.patch).

---

## 4. Flash Layout, U-Boot Verification & Boot Sequence

### 4.1 Dual Firmware Banks & Signed Image Verification
- U-Boot version: `U-Boot V6.0.20P10N1 20220414200429`
- **Bank 0 (`mtd7`, base `0x1a00000`):** `ZTEGF680606MA`, rootfs alias `mtd10` starts at `bank + 0x20000`, size `0x27e0000` (41,811,968 B).
  - Signed image covers `bank + 0..0x1500000` -> rootfs offset **`0x0..0x14e0000`** is CRC32 + SHA-256 + RSA verified (against `/tagparam/paramtag`) by U-Boot!
  - Rootfs tail **`0x14e0000..0x27e0000`** (~19 MiB, 152 eraseblocks) is **NOT read by U-Boot's signature check**.
- **Bank 1 (`mtd8`, base `0x4200000`):** `ZTEGF680604MA`, factory fallback bank.
- **Bank Selector (`mtd2` "others"):** Stores `BootImageNum=0x0` or `0x1`.
  - **Quirk:** `upgradetest switchver` is a **no-op on Bank 0** on `ZTEGF680606MA`, but **works on Bank 1** to switch back to Bank 0.
  - Modifying any byte in Bank 0's verified prefix (`0x0..0x14e0000`) forces U-Boot to reject Bank 0 and automatically boot Bank 1.
- **Full U-Boot/JFFS2 details:** See [`BOOT_PERSISTENCE_RE.md`](BOOT_PERSISTENCE_RE.md).

### 4.2 Stock `/etc/init.d/rcS` Early Boot Sequence (Verified on Router)
1. Sources `/etc/default/rcS`, `S00tagparam` (`mtd3` -> `/tagparam`), `S01userconfig` (tmpfs `/var` 30 MiB, `/mnt` 1 MiB; mounts `mtd5` -> `/userconfig`, `mtd6` -> `/usr/local/ct`, `mtd4` -> `/wlan`), `S03usercustom` (`mtd9` -> `/usercustom`).
2. Checks `/userconfig/sctypech`: **TRAP — if this file exists, `rcS` skips ALL `/etc/rcS.d/S??*` scripts AND `pc&`!** Never create it.
3. Runs `/etc/rcS.d/S??*` synchronously in order: `S31emacs`, `S40network`, `S43BSPDriver` (`insmod bspdriver.ko`), **`S99autorun`** (runs **BEFORE** `pc&`/`cspd` and **AFTER** `/userconfig` is mounted!), `S99modules`.
4. Note: `/mnt/usb1_1` is **NOT mounted** during `rcS` (USB is hotplugged later by `cspd`/`xhci`). Any early-boot kill-switch MUST live in `/userconfig` (mtd5), NOT USB.
5. Starts `pc&`, which spawns `cspd`, which loads Wi-Fi drivers:
   - Card 0 (2.4 GHz): writes `/var/tmp/mt7603e.dat`, runs `insmod /kmodule/mt7603e_ap.ko workmode=%d`, sets MAC, runs `ifconfig wlan0 up`.
   - Card 1 (5 GHz): writes `/var/tmp/mt7615e.dat`, runs `insmod /kmodule/mt7615_ap.ko`, sets MAC, runs `ifconfig wlan4 up`.

### 4.3 `mt7603e_ap.ko` <-> `mt7615_ap.ko` Cross-Module Dependency
Stock `mt7615_ap.ko` imports **9 symbols** exported by `mt7603e_ap.ko`:
- 7 pointer slots (`.bss`, 4 B each): `ZTE_wifi1_mcast_xmit`, `ZTE_wifi1_bcast_xmit`, `ZTE_wifi1_unicast_xmit`, `ZTE_wifi1_lookup_unicast_xmit`, `ZTE_wifi1_pkt_count_hook`, `apcli_bcast_xmit`, `apcli_unicast_xmit`.
- Dual-band WSC state: `WscDualbandSelect[72]` and `void WscGlobalSelectSet(unsigned int val)` (`*(u32 *)(WscDualbandSelect + 4) |= val`).
- `mt7615_ap.ko`'s `wlan_hardforward_init` writes its own callbacks into those 7 pointer slots at load time.

### 4.4 Loaded Proprietary Kernel Modules (Reference for OpenWrt)
```text
patch, bspdriver, optical, zx_ponreg, tm, netdriver, zte_gpon, gpondrv,
zte_xgmii, switch, kudp, voip_codec, dsp_dev, usrline_zlk, usb_led,
mt7603e_ap, mt7615_ap
```
Ethernet/switch uses `tm.ko` + `switch.ko` + `netdriver.ko` + `bspdriver.ko` (`eth0..eth3`, `sw`, `br0`, `idm0/1`, `pon0`).

---

## 5. Graveyard: Everything That Was Tried and Failed (DO NOT REPEAT!)

| # | What Was Tried | Exact Failure / Symptom | Root Cause & Verified Fix |
| :--- | :--- | :--- | :--- |
| 1 | `echo 0000:00:00.0 > /sys/bus/pci/drivers/mt_drv/unbind` or `rmmod mt7603e_ap` on live router | **Instant hard reboot in `<1s`** even with `panic_on_oops=0` | `mt7615_ap` holds refcount on `mt7603e_ap` + ZTE `bspdriver`/IDM hooks crash on PCI unbind. **Never unbind/rmmod stock Wi-Fi drivers live.** Use pre-`cspd` `mount --bind` at boot instead. |
| 2 | Loading custom `mt7603e_ap.ko` alongside stock `mt7603e_ap` with driver name `mt_drv` | `insmod` fails with `EBUSY` (`rc=16`) | PCI driver name `mt_drv` already registered. Side-by-side non-probing ABI tests require `-DRTMP_DRV_NAME_OVERRIDE="mt_drv_test"` and omitting `F680_COMPAT_EXPORTS`. |
| 3 | Triggering `cspd` `wlan_handle_restart` (`0xa221`) for RAM-only driver reload | Does not unload/reload `.ko` | `cspd` disassembly (`0x136db8`) proved `wlan_handle_restart` only propagates config/DB events (`0x2103`). `rlk_wlan_driver_mod_rmmod` (`0x3c118`) only runs on inbound bus events (`0xa219`/`0xa443`) and never calls `rmmod mt7615_ap.ko`. |
| 4 | Booting first rebuilt `mt7603e_ap.ko` (1,889,016 B) without ZTE PCIe/DMA/VFS fixes | **Boot hang / Wi-Fi never came up** (recovered via single power-cycle dead-man switch) | **Three simultaneous bugs:** (a) bare `readl()` instead of `fixed_pci_read_u32(0, addr)` raced ZX279128 PCIe spinlock; (b) missing `arch_setup_dma_ops(&pdev->dev, 0, 0, NULL, true)` + `pci_alloc_consistent(..., GFP_ATOMIC)` exhausted the 256 KiB non-coherent atomic DMA pool (`CONFIG_DMA_CMA` off); (c) `RtmpOSFileRead` called `f_op->read` which is `NULL` on Linux 4.1 `tmpfs`/`jffs2` (`vfs_read`/`vfs_write` required). |
| 5 | Linking `mt7603e_ap.ko` with bare `ld.lld -r` without `scripts/module-common.lds` | `mt7603e_ap.ko` booted and worked, **but `mt7615_ap.ko` failed to load** (5 GHz completely absent!) | Without Linux's `scripts/module-common.lds`, `EXPORT_SYMBOL` emitted 17 separate `___ksymtab+<sym>` sections (3 underscores) instead of one merged `__ksymtab` section (2 underscores). Kernel module loader saw **0 exports**. Fixed by passing `-T scripts/module-common.lds` to `ld.lld -r`. |
| 6 | Running two `/userconfig/udhcpc` instances concurrently (`apcli0` + `apclii0`) | Second `udhcpc` failed: `socket: Address in use (os error 98)` | `src/udhcpc.rs` called `UdpSocket::bind(("0.0.0.0", 68))` **before** `SO_REUSEADDR` and `SO_BINDTODEVICE`. Fixed by creating raw `AF_INET`/`SOCK_DGRAM` socket, setting `SO_REUSEADDR=1` + `SO_BINDTODEVICE` **before** `bind()`. |
| 7 | Overwriting `/userconfig/mt7603e_ap.ko` in place while bind-mounted over `/kmodule/mt7603e_ap.ko` | Round-trip SHA-256 mismatch / `EBUSY` | Target inode is active bind-mount source. Always upload to `/userconfig/mt7603e_ap.ko.new` and atomically `mv -f` over `/userconfig/mt7603e_ap.ko`. |
| 8 | Hardcoding byte size / full bind-mount logic directly inside `/etc/rcS.d/S99autorun` | Forces risky signed-rootfs remount on every driver rebuild | Keep `/etc/rcS.d/S99autorun` as a 278-byte dead-man-switch stub that deletes+syncs `/userconfig/try_mt7603` and delegates to writable `/userconfig/pre_cspd.sh`. |
| 9 | Reading `/dev/kmsg` synchronously over telnet | **Hangs telnet session indefinitely** | `/dev/kmsg` never sends EOF. Never run `cat /dev/kmsg` synchronously over telnet. |
| 10 | Using `$((...))`, `head`, `tail`, `dd`, `wc`, `base64`, `ping -W`, `sed -E`, or `wlandiagcli scan 0` (with public driver) on F680 BusyBox | Syntax error / invalid option / empty scan | F680 BusyBox v1.17.2 has **no shell arithmetic `$((...))`** (use `awk`), no `head`/`tail`/`base64` (use `sed -n`), `ping` timeout flag is **`-T`** (not `-W`), `sed` extended regex is **`-r`** (not `-E`), and public `mt7603e_ap.ko` scans via `iwpriv wlan0 set SiteSurvey=1; sleep 3; iwpriv wlan0 get_site_survey`. |
| 11 | Compiling kernel `asm/uaccess.h` with Clang 19 | Assembler error on `sbcccs` | Legacy ARM syntax `sbcccs` must be UAL `sbcscc` in `arch/arm/include/asm/uaccess.h`. |
| 12 | Direct `ifconfig br0 <ip>` or `sendcmd 1 DB set` Wi-Fi experiments without UART | Web UI 400 errors or permanent Wi-Fi lockout across reboots | `cspd`/`httpd` validate LAN IP against DB; Wi-Fi DB changes persist across reboots and can lock out Wi-Fi-only recovery. Never touch Wi-Fi DB keys on a UART-less unit. |
| 13 | Editing `/etc/rcS.d/S99autorun` directly without checking `mtd10` verified prefix | U-Boot rejects Bank 0 and falls back to Bank 1 | Block `0x14c0000` (inside verified prefix) still has ~46 KB free on stock; JFFS2 may allocate nodes there unless pushed into the unverified tail (`>= 0x14e0000`) and any touched prefix block is raw-restored from Bank 1 via `flashblock`. Always read back `mtd10` `0x0..0x14e0000` before rebooting. |
| 14 | Using Linux 4.1.25 `ip route replace default nexthop ... nexthop ...` for dual-uplink ECMP | 60–70% packet loss; almost every TCP/TLS/VPN stream stalls while tiny single-packet probes occasionally pass | Linux 4.1 `fib_select_multipath` (before Linux 4.4 added L3/L4 flow-hash ECMP) is **per-packet** round-robin. Conntrack SNAT keeps packet #1's source IP, then packet #2 leaves the *other* radio carrying the first radio's IP. Fix on 4.1: single default route in `main` + stateless `iptables -t mangle` non-contiguous bitmask fwmarks (`-d 0.0.0.0/0.0.0.1` -> `0x65` -> table `101`; `-d 0.0.0.1/0.0.0.1` -> `0x66` -> table `102`) + `arp_filter=1`, `arp_ignore=1`, `arp_announce=2`. (OpenWrt on Linux 5.15+/6.x fixes ECMP cleanly via `fib_multipath_hash_policy=1` + `xt_connmark`.) |

---

## 6. OpenWrt Porting Roadmap & Open Unknowns

### What We Already Have Extracted / Solved
- Full decompressed stock kernel (`0uImage` -> `vmlinux`, 7.37 MiB) + complete `/proc/config.gz`.
- Complete stock rootfs dumps (`mtd10` Bank 0, Bank 1 verified intact).
- Exact SoC memory map (`PHYS_OFFSET=0x40000000`, `PAGE_OFFSET=0xC0000000`), IRQ map, PCIe device IDs, ZX279128 PCIe errata (`fixed_pci_read_u32` + `dma-coherent`), and `/wlan/caldata` + `/wlan/caldata5g` calibration locations.
- Working ARMv7 soft-float cross-compilation pipeline (NDK Clang 19 + `ld.lld` + Rust `armv7-unknown-linux-musleabi` + `rust-lld`).

### What Future Agents Should Investigate Next for OpenWrt
1. **Hardware UART access (strongly recommended before flashing any OpenWrt kernel!):**
   - Locate the 4-pin `ttyAMA0` (PL011, 115200 8N1, 3.3V) UART header on the F680 V6.0 PCB so U-Boot TFTP/RAM-boot (`bootm` in RAM without flashing!) is possible.
2. **Extract the Device Tree (DTB) from `0uImage` / `vmlinux`:**
   - Check if `0uImage` has an appended DTB (`0xd00dfeed` FDT magic) or built-in `.dtb` inside `vmlinux` — this gives every MMIO base address (`uart-pl011`, `GIC`, `pcie0`/`pcie1`, `dwc2`/`xhci` USB, `nand`/`spi-nor`, `gpio`, `leds`, `ethernet/switch`).
3. **Check U-Boot RSA signature enforcement on Bank 1 vs RAM boot:**
   - U-Boot verifies `SHA-256 + RSA` over `bank+0x114..0x1500000` using `/tagparam/paramtag`. Can U-Boot boot an unsigned kernel via serial console (`tftpboot` + `bootm`), OR does `kexec` work from stock Linux 4.1.25 (check `CONFIG_KEXEC` in `routerfiles/config`), OR is UART/JTAG/SPI-programmer needed to replace U-Boot?
4. **Mainline / OpenWrt drivers for ZX279128 peripherals:**
   - **Wi-Fi (easy!):** Mainline OpenWrt `mt76` natively supports **both** MT7603E (`mt7603e`) and MT7615E (`mt7615e`) with full AP + STA + WPA2/WPA3-Enterprise (`wpa_supplicant`) — just ensure `dma-coherent` in DT and audit the ZX279128 PCIe root complex driver for the `fixed_pci_read_u32` errata!
   - **Ethernet / Switch (hardest part):** Stock uses proprietary `tm.ko`, `switch.ko`, `netdriver.ko`, `bspdriver.ko` on ZX279128's integrated PON/switch fabric. Disassembling `netdriver.ko` (23 KB) and `switch.ko` (182 KB) will reveal the GMAC/DMA ring registers and MDIO/PHY layout.
   - **Flash / MTD:** Check NAND/SPI-NAND controller driver in `vmlinux` (`0uImage` strings/symbols) so OpenWrt can mount/preserve `mtd3` (`/tagparam`) and `mtd4` (`/wlan`).
