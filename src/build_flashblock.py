#!/usr/bin/env python3
"""build_flashblock.py - tiny static ARM MTD block restore/write helper.

Usage: flashblock DEV HEX_OFF HEX_LEN SRC
Erases [off, off+len) on an MTD char device (MEMERASE ioctl) and writes
the contents of SRC there (lseek + read/write loop + fsync).
Used to restore a single rootfs eraseblock from a raw backup on the inactive
firmware bank while leaving the signed image prefix untouched.
"""
import struct, sys
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM

ASM = r"""
.syntax unified
.arm

_start:
    b       real_start

.align 2
erase_struct:
    .word 0, 0
seek_res:
    .word 0, 0
msg_usage:
    .asciz "usage: flashblock DEV HEX_OFF HEX_LEN SRC\n"
.align 2

real_start:
    ldr     r0, [sp]
    cmp     r0, #5
    blt     usage
    @ open dev O_RDWR
    ldr     r0, [sp, #8]
    mov     r1, #2
    mov     r2, #0
    mov     r7, #5
    svc     #0
    cmp     r0, #0
    blt     err1
    mov     r11, r0          @ dev fd
    @ offset
    ldr     r0, [sp, #12]
    bl      parse_hex
    mov     r6, r0           @ offset
    @ length
    ldr     r0, [sp, #16]
    bl      parse_hex
    mov     r5, r0           @ remaining
    @ open src O_RDONLY
    ldr     r0, [sp, #20]
    mov     r1, #0
    mov     r2, #0
    mov     r7, #5
    svc     #0
    cmp     r0, #0
    blt     err2
    mov     r8, r0           @ src fd

    @ erase struct {start, length}
    adr     r1, erase_struct
    str     r6, [r1]
    str     r5, [r1, #4]
    mov     r0, r11
    mov     r2, r1
    movw    r1, #0x4d02
    movt    r1, #0x4008      @ MEMERASE (_IOW('M', 2, struct erase_info_user))
    mov     r7, #54          @ ioctl
    svc     #0
    cmp     r0, #0
    blt     err3

    @ lseek dev to offset
    mov     r0, r11
    mov     r1, #0
    mov     r2, r6
    adr     r3, seek_res
    mov     r4, #0
    mov     r7, #140
    svc     #0
    cmp     r0, #0
    blt     err4

read_loop:
    cmp     r5, #0
    beq     all_done
    mov     r4, r5
    cmp     r4, #0x4000
    movhi   r4, #0x4000
    @ read(src, buf, chunk)
    mov     r0, r8
    adr     r1, buf
    mov     r2, r4
    mov     r7, #3
    svc     #0
    cmp     r0, #0
    ble     err5
    mov     r4, r0
    adr     r10, buf
    mov     r9, #0
write_loop:
    cmp     r9, r4
    bge     got_chunk
    add     r1, r10, r9
    mov     r2, r4
    sub     r2, r2, r9
    mov     r0, r11
    mov     r7, #4
    svc     #0
    cmp     r0, #0
    ble     err6
    add     r9, r9, r0
    b       write_loop
got_chunk:
    sub     r5, r5, r4
    b       read_loop

all_done:
    mov     r0, r11
    mov     r7, #118         @ fsync
    svc     #0
    mov     r0, r11
    mov     r7, #6
    svc     #0
    mov     r0, r8
    mov     r7, #6
    svc     #0
    mov     r0, #0
    mov     r7, #1
    svc     #0

usage:
    adr     r1, msg_usage
usage_loop:
    ldrb    r0, [r1], #1
    cmp     r0, #0
    beq     usage_exit
    push    {r1, lr}
    adr     r1, ubuf
    strb    r0, [r1]
    mov     r0, #1
    mov     r2, #1
    mov     r7, #4
    svc     #0
    pop     {r1, lr}
    b       usage_loop
usage_exit:
    mov     r0, #2
    mov     r7, #1
    svc     #0

err1:
    mov     r0, #1
    b       err_exit
err2:
    mov     r0, #2
    b       err_exit
err3:
    mov     r0, #3
    b       err_exit
err4:
    mov     r0, #4
    b       err_exit
err5:
    mov     r0, #5
    b       err_exit
err6:
    mov     r0, #6
err_exit:
    mov     r7, #1
    svc     #0

@ parse_hex: r0 = string -> value in r0 (optional 0x prefix)
parse_hex:
    mov     r1, r0
    ldrb    r2, [r1]
    cmp     r2, #48
    bne     ph_loop
    ldrb    r2, [r1, #1]
    cmp     r2, #120
    beq     ph_skip
    cmp     r2, #88
    bne     ph_loop
ph_skip:
    add     r1, r1, #2
ph_loop:
    mov     r0, #0
ph_next:
    ldrb    r2, [r1], #1
    cmp     r2, #0
    beq     ph_done
    cmp     r2, #10
    beq     ph_done
    cmp     r2, #13
    beq     ph_done
    cmp     r2, #48
    blt     ph_bad
    cmp     r2, #57
    ble     ph_digit
    cmp     r2, #97
    blt     ph_upper
    cmp     r2, #102
    bgt     ph_bad
    sub     r2, r2, #87
    b       ph_accum
ph_upper:
    cmp     r2, #65
    blt     ph_bad
    cmp     r2, #70
    bgt     ph_bad
    sub     r2, r2, #55
    b       ph_accum
ph_digit:
    sub     r2, r2, #48
ph_accum:
    lsl     r0, r0, #4
    orr     r0, r0, r2
    b       ph_next
ph_done:
    bx      lr
ph_bad:
    mov     r0, #0
    bx      lr

.align 2
ubuf:
    .space 4
buf:
    .space 0x4000
"""

BASE = 0x00010000
CODE_OFF = 0x100

def build(out_path):
    ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    encoding, count = ks.asm(ASM, addr=BASE + CODE_OFF)
    code = bytes(encoding)
    filesz = CODE_OFF + len(code)
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH", 2, 40, 1, BASE + CODE_OFF, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0)
    phdr = struct.pack("<IIIIIIII", 1, 0, BASE, BASE, filesz, filesz, 7, 0x1000)
    blob = ehdr + phdr
    blob += b"\x00" * (CODE_OFF - len(blob))
    blob += code
    with open(out_path, "wb") as f:
        f.write(blob)
    print("assembled %d instructions, code=%d, file=%d bytes" % (count, len(code), len(blob)))

if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "flashblock")
