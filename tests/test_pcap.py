"""
Tests for pcap reading/parsing.
"""
import unittest
import sys
import os
import struct
import tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from utils.pcap import (
    PcapReader, Frame, write_pcap,
    _mac_str, _find_llc_offset,
)


class TestMacStr(unittest.TestCase):
    def test_mac_format(self):
        mac = _mac_str(b"\x00\x11\x22\x33\x44\x55")
        self.assertEqual(mac, "00:11:22:33:44:55")

    def test_mac_format_all_zeros(self):
        mac = _mac_str(b"\x00\x00\x00\x00\x00\x00")
        self.assertEqual(mac, "00:00:00:00:00:00")


class TestWriteAndReadPcap(unittest.TestCase):
    def test_write_read_roundtrip(self):
        # Build minimal frames
        frames = [b"\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00" + b"\x00" * 88]
        frames.append(b"\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00" + b"\x01" * 88)

        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            path = f.name

        try:
            write_pcap(frames, path)
            self.assertTrue(os.path.exists(path))
            self.assertGreater(os.path.getsize(path), 0)

            with PcapReader(path) as reader:
                read_frames = list(reader.frames())
                self.assertGreaterEqual(len(read_frames), 1)
        finally:
            os.unlink(path)


class TestLLCOffset(unittest.TestCase):
    def test_null_data(self):
        # Data that's too short
        offset = _find_llc_offset(b"\x00" * 10)
        self.assertEqual(offset, -1)


class TestFrameNamedtuple(unittest.TestCase):
    def test_frame_fields(self):
        f = Frame(1.0, "aa:bb", "cc:dd", "ee:ff", 0, 8, 6, -50, b"data", 4)
        self.assertEqual(f.timestamp, 1.0)
        self.assertEqual(f.src, "aa:bb")
        self.assertEqual(f.channel, 6)
        self.assertEqual(f.signal_dbm, -50)


if __name__ == "__main__":
    unittest.main()
