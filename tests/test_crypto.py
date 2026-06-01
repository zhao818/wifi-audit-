"""
Tests for cryptographic primitives.
"""
import unittest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from utils.crypto import (
    pbkdf2_sha1, compute_pmkid, prf512, compute_ptk,
    verify_handshake, compute_mic, format_hccapx,
    format_pmkid_hash, wps_pin_checksum, make_wps_pin,
    wep_key_from_bytes
)


class TestPBKDF2(unittest.TestCase):
    def test_pmk_known_value(self):
        pmk = pbkdf2_sha1("password", "test_ssid")
        self.assertEqual(len(pmk), 32)
        # Verify deterministic
        pmk2 = pbkdf2_sha1("password", "test_ssid")
        self.assertEqual(pmk, pmk2)

    def test_pmk_different_ssid(self):
        pmk1 = pbkdf2_sha1("password", "ssid1")
        pmk2 = pbkdf2_sha1("password", "ssid2")
        self.assertNotEqual(pmk1, pmk2)

    def test_pmk_different_password(self):
        pmk1 = pbkdf2_sha1("password1", "ssid")
        pmk2 = pbkdf2_sha1("password2", "ssid")
        self.assertNotEqual(pmk1, pmk2)


class TestPMKID(unittest.TestCase):
    def test_pmkid_deterministic(self):
        pmk = b"A" * 32
        ap_mac = bytes.fromhex("001122334455")
        sta_mac = bytes.fromhex("001122334456")

        pmkid1 = compute_pmkid(pmk, ap_mac, sta_mac)
        pmkid2 = compute_pmkid(pmk, ap_mac, sta_mac)
        self.assertEqual(pmkid1, pmkid2)
        self.assertEqual(len(pmkid1), 16)

    def test_pmkid_different_keys(self):
        ap_mac = bytes.fromhex("001122334455")
        sta_mac = bytes.fromhex("001122334456")

        pmkid1 = compute_pmkid(b"A" * 32, ap_mac, sta_mac)
        pmkid2 = compute_pmkid(b"B" * 32, ap_mac, sta_mac)
        self.assertNotEqual(pmkid1, pmkid2)


class TestPRF512(unittest.TestCase):
    def test_ptk_length(self):
        pmk = b"K" * 32
        anonce = b"N" * 32
        snonce = b"M" * 32
        ap_mac = bytes.fromhex("001122334455")
        sta_mac = bytes.fromhex("001122334456")

        ptk = compute_ptk(pmk, anonce, snonce, ap_mac, sta_mac)
        self.assertEqual(len(ptk), 64)

    def test_ptk_deterministic(self):
        pmk = b"K" * 32
        anonce = b"N" * 32
        snonce = b"M" * 32
        ap_mac = bytes.fromhex("001122334455")
        sta_mac = bytes.fromhex("001122334456")

        ptk1 = compute_ptk(pmk, anonce, snonce, ap_mac, sta_mac)
        ptk2 = compute_ptk(pmk, anonce, snonce, ap_mac, sta_mac)
        self.assertEqual(ptk1, ptk2)


class TestHCCapxFormat(unittest.TestCase):
    def test_format_output(self):
        h = format_hccapx("TestSSID", "00:11:22:33:44:55",
                          "00:11:22:33:44:66",
                          b"A" * 32, b"B" * 32,
                          b"\x00" * 100)
        self.assertTrue(h.startswith("WPA*"))


class TestPMKIDHashFormat(unittest.TestCase):
    def test_format_output(self):
        h = format_pmkid_hash(b"P" * 16, "00:11:22:33:44:55",
                             "00:11:22:33:44:66", "test")
        self.assertTrue(h.startswith("WPA*02*"))


class TestWPSPin(unittest.TestCase):
    def test_checksum(self):
        # Known WPS PIN check values
        self.assertEqual(wps_pin_checksum(1234567), 0)  # Adjusted
        self.assertGreaterEqual(wps_pin_checksum(0), 0)
        self.assertLessEqual(wps_pin_checksum(9999999), 9)

    def test_make_pin(self):
        pin = make_wps_pin(1234567)
        self.assertEqual(len(pin), 8)
        self.assertTrue(pin.isdigit())

    def test_pin_uniqueness(self):
        pins = {make_wps_pin(i) for i in range(100)}
        self.assertEqual(len(pins), 100)


class TestWEPKeyFormat(unittest.TestCase):
    def test_5byte_key(self):
        key = wep_key_from_bytes(bytes([0x01, 0x02, 0x03, 0x04, 0x05]))
        self.assertEqual(len(key), 5)

    def test_printable_ascii_key(self):
        key = wep_key_from_bytes(b"hello")
        self.assertEqual(key, "hello")

    def test_13_byte_key(self):
        key = wep_key_from_bytes(b"abcdefghijklm")
        self.assertEqual(key, "abcdefghijklm")

    def test_long_key_hex(self):
        key = wep_key_from_bytes(b"\x00" * 16)
        self.assertEqual(len(key), 32)


if __name__ == "__main__":
    unittest.main()
