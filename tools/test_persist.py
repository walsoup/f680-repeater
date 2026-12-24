#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the verified-tail boot persistence helpers in persist.py."""

import struct
import threading
import unittest
import urllib.request
import zlib
from pathlib import Path

from persist import (
    BANK0_DATE,
    BANK0_ENTRY_LEN,
    BANK0_PAYLOAD_LEN,
    BANK0_VERSION,
    BLOCK_SIZE,
    HEADER_MAGIC,
    PersistAbort,
    PersistHandler,
    _hook_content_ok,
    bank_payload_crc,
    find_changed_blocks,
    parse_bank_header,
    parse_cmdline_bank,
    parse_soft_version,
    start_persist_server,
    strip_telnet_junk,
    validate_rootfs_tail_layout,
)
from onboard import find_port, parse_df_free_kb


def make_header_block(payload_len=BANK0_PAYLOAD_LEN, payload_crc=0x68818728,
                      version=BANK0_VERSION, date=BANK0_DATE,
                      header_crc_override=None):
    block = bytearray(BLOCK_SIZE)
    block[0:16] = HEADER_MAGIC
    struct.pack_into("<I", block, 0x10, 0x100)
    header = bytearray(0xcc)
    struct.pack_into("<I", header, 0x34, payload_len)
    struct.pack_into("<I", header, 0x3c, payload_crc)
    vb = version.encode()
    db = date.encode()
    header[0x10:0x10 + len(vb)] = vb  # block+0x124, covered by the header CRC
    block[0x114:0x114 + 0xcc] = header
    crc = zlib.crc32(header) & 0xffffffff if header_crc_override is None else header_crc_override
    struct.pack_into("<I", block, 0x114 + 0xcc, crc)
    block[0x1e4:0x1e4 + len(db)] = db
    return bytes(block)


class TestCmdlineBankParsing(unittest.TestCase):
    def test_bank0_cmdline(self):
        line = ("console=ttyAMA0,115200n8 root=/dev/mtdblock10 ro rootfstype=jffs2 "
                "mem=128M; U-Boot V6.0.20P10N1 20220414200429 0x1a00000 0x0 0x8f 0x83")
        b = parse_cmdline_bank(line)
        self.assertEqual(b["base"], 0x1a00000)
        self.assertEqual(b["index"], 0)
        self.assertEqual(b["state0"], 0x8f)
        self.assertEqual(b["state1"], 0x83)

    def test_bank1_cmdline(self):
        line = ("... U-Boot V6.0.20P10N1 20220414200429 0x4200000 0x1 0x83 0x8f")
        b = parse_cmdline_bank(line)
        self.assertEqual((b["base"], b["index"]), (0x4200000, 1))

    def test_bad_cmdline(self):
        self.assertIsNone(parse_cmdline_bank("root=/dev/mtdblock10 ro"))
        self.assertIsNone(parse_cmdline_bank("x 0x1 0x2 nope 0x4"))

    def test_cmdline_with_telnet_noise(self):
        line = ("console=ttyAMA0 root=/dev/mtdblock10 ro\n"
                "... 0x1a00000 0x0 0x8f 0x83\n/ # echo __END_ABCDEFGHIJ__")
        b = parse_cmdline_bank(line)
        self.assertEqual((b["base"], b["index"]), (0x1a00000, 0))

    def test_soft_version_with_noise(self):
        self.assertEqual(parse_soft_version("ZTEGF680606MA\n/ # echo __END_ABCDEFGHIJ__"),
                         "ZTEGF680606MA")


class TestTelnetNoiseStripping(unittest.TestCase):
    def test_strip_trailing_marker_echo(self):
        raw = ("__FILE_BEGIN__\n#!/bin/sh\nexit 0\n__FILE_END__\n"
               "/ # echo __END_ABCDEFGHIJ__")
        self.assertEqual(strip_telnet_junk(raw),
                         "__FILE_BEGIN__\n#!/bin/sh\nexit 0\n__FILE_END__")

    def test_strip_leading_marker_echo_line(self):
        raw = "echo __END_ABCDEFGHIJ__\n#!/bin/sh\nexit 0"
        self.assertEqual(strip_telnet_junk(raw), "#!/bin/sh\nexit 0")


class TestBankHeader(unittest.TestCase):
    def test_valid_bank0_header(self):
        info = parse_bank_header(make_header_block())
        self.assertIsNotNone(info)
        self.assertEqual(info["payload_len"], BANK0_PAYLOAD_LEN)
        self.assertEqual(info["payload_crc"], 0x68818728)
        self.assertEqual(info["entry_len"], BANK0_ENTRY_LEN)
        self.assertEqual(info["version"], "ZTEGF680606MA")
        self.assertEqual(info["date"], "20220414200429")

    def test_bad_magic_rejected(self):
        block = bytearray(make_header_block())
        block[0] = 0
        self.assertIsNone(parse_bank_header(bytes(block)))

    def test_bad_header_crc_rejected(self):
        self.assertIsNone(parse_bank_header(make_header_block(header_crc_override=0xdeadbeef)))

    def test_bad_header_offset_rejected(self):
        block = bytearray(make_header_block())
        struct.pack_into("<I", block, 0x10, 0x200)
        self.assertIsNone(parse_bank_header(bytes(block)))

    def test_short_block_rejected(self):
        self.assertIsNone(parse_bank_header(b"\x99" * 16))


class TestPayloadCrcAndLayout(unittest.TestCase):
    def test_payload_crc_matches_zlib(self):
        hdr = make_header_block(payload_len=0x3fdc0, payload_crc=0)
        # tail_len = 0x1fdc0, prefix_needed = 0x20000
        tail = bytes((i * 7) & 0xff for i in range(0x1fdc0))
        hdr = hdr[:0x240] + tail + hdr[0x240 + 0x1fdc0:]
        prefix = bytes((i * 13 + 3) & 0xff for i in range(BLOCK_SIZE))
        expected = zlib.crc32(tail + prefix) & 0xffffffff
        self.assertEqual(bank_payload_crc(hdr, prefix, 0x3fdc0), expected)

    def test_payload_crc_too_short_raises(self):
        with self.assertRaises(ValueError):
            bank_payload_crc(make_header_block(), b"\x00" * 10, BANK0_PAYLOAD_LEN)

    def test_valid_tail_layout(self):
        used = b"\x11" * BLOCK_SIZE
        free = b"\xff" * BLOCK_SIZE
        validate_rootfs_tail_layout(used * 2 + free * 2, 2)

    def test_free_block_inside_prefix_rejected(self):
        used = b"\x11" * BLOCK_SIZE
        free = b"\xff" * BLOCK_SIZE
        with self.assertRaises(ValueError):
            validate_rootfs_tail_layout(used + free + used + free, 3)

    def test_nonfree_block_outside_prefix_rejected(self):
        used = b"\x11" * BLOCK_SIZE
        free = b"\xff" * BLOCK_SIZE
        with self.assertRaises(ValueError):
            validate_rootfs_tail_layout(used * 2 + free + used, 2)

    def test_changed_blocks(self):
        base = [bytes([i]) * BLOCK_SIZE for i in range(4)]
        cur = list(base)
        cur[1] = b"\xaa" * BLOCK_SIZE
        cur[3] = b"\xbb" * BLOCK_SIZE
        self.assertEqual(find_changed_blocks(b"".join(base), b"".join(cur)), [1, 3])
        self.assertEqual(find_changed_blocks(b"".join(base), b"".join(base)), [])

    def test_changed_blocks_bad_sizes(self):
        with self.assertRaises(ValueError):
            find_changed_blocks(b"\x00" * BLOCK_SIZE, b"\x00" * (BLOCK_SIZE * 2))
        with self.assertRaises(ValueError):
            find_changed_blocks(b"\x00" * 4, b"\x00" * 4)


class TestHookCompareAndDf(unittest.TestCase):
    def test_hook_content_ok(self):
        expected = b"#!/bin/sh\n( sleep 25; /userconfig/repeater_up.sh ) >/userconfig/repeater_boot.log 2>&1 &\nexit 0\n"
        self.assertTrue(_hook_content_ok("#!/bin/sh\r\n( sleep 25; /userconfig/repeater_up.sh ) >/userconfig/repeater_boot.log 2>&1 &\r\nexit 0\r\n", expected))
        self.assertFalse(_hook_content_ok("#!/bin/sh\nexit 1\n", expected))

    def test_df_free_mount_parameter(self):
        out = "Filesystem 1024-blocks Used Available Use% Mounted on\n/dev/root 40832 22480 18352 55% /\n"
        self.assertEqual(parse_df_free_kb(out, "/"), 18352)


class TestPersistHttpTransfer(unittest.TestCase):
    def test_get_one_shot_and_put_upload(self):
        routes = {"/f/abc": b"hello"}
        one_shot = {"/f/abc"}
        uploads = {}
        events = {}
        port = find_port(18130)
        httpd = start_persist_server(port, routes, one_shot, uploads, events)
        try:
            base = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(base + "/f/abc", timeout=5) as r:
                self.assertEqual(r.read(), b"hello")
            self.assertNotIn("/f/abc", routes)
            event = threading.Event()
            events["tok1"] = event
            req = urllib.request.Request(base + "/upload/tok1", data=b"payload-123", method="PUT")
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
            self.assertTrue(event.wait(2))
            self.assertEqual(uploads.get("tok1"), b"payload-123")
        finally:
            httpd.shutdown()
            httpd.server_close()
            PersistHandler.uploads.clear()
            PersistHandler.upload_events.clear()


if __name__ == "__main__":
    unittest.main()
