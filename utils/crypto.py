"""
WPA/WPA2 cryptographic primitives.
PBKDF2-HMAC-SHA1, PMK, PTK (PRF-512), MIC verification.
"""
import hmac
import hashlib
import struct
from hashlib import pbkdf2_hmac, sha1, md5


def pbkdf2_sha1(password: str, ssid: str, iterations: int = 4096) -> bytes:
    """Derive Pairwise Master Key from password + SSID."""
    return pbkdf2_hmac("sha1", password.encode("utf-8"), ssid.encode("utf-8"), iterations, 32)


def prf512(key: bytes, a_text: bytes, b_text: bytes) -> bytes:
    """WPA2 PRF-512: derive PTK from PMK + nonces + MACs."""
    result = b""
    for i in range(4):
        data = b_text + a_text + bytes([i])
        result += hmac.new(key, data, sha1).digest()
    return result[:64]


def compute_ptk(pmk: bytes, anonce: bytes, snonce: bytes, ap_mac: bytes, sta_mac: bytes) -> bytes:
    """Compute Pairwise Transient Key from handshake parameters."""
    b = min(ap_mac, sta_mac) + max(ap_mac, sta_mac)
    a = min(anonce, snonce) + max(anonce, snonce)
    return prf512(pmk, a, b)


def compute_mic(ptk: bytes, eapol_frame: bytes, wpa_version: int = 2) -> bytes:
    """Compute MIC for EAPOL frame 2/4 or 4/4.
    wpa_version: 1 = HMAC-MD5, 2 = AES-CMAC (first 16 bytes of KCK used as key)
    """
    kck = ptk[:16]
    key_data_length = len(eapol_frame) - 1

    frame = bytearray(eapol_frame)

    if key_data_length >= 81:
        frame[81:81 + 16] = b"\x00" * 16

    if wpa_version == 1:
        return hmac.new(kck, bytes(frame), md5).digest()[:16]
    else:
        return hmac.new(kck, bytes(frame), sha1).digest()[:16]


def compute_pmkid(pmk: bytes, ap_mac: bytes, sta_mac: bytes) -> bytes:
    """PMKID = HMAC-SHA1-128(PMK, "PMK Name" + AP_MAC + STA_MAC)."""
    data = b"PMK Name" + ap_mac + sta_mac
    return hmac.new(pmk, data, sha1).digest()[:16]


def verify_handshake(pmk: bytes, anonce: bytes, snonce: bytes,
                     ap_mac: bytes, sta_mac: bytes,
                     eapol_frame: bytes, mic_to_check: bytes,
                     wpa_version: int = 2) -> bool:
    """Verify a WPA handshake by recomputing MIC."""
    ptk = compute_ptk(pmk, anonce, snonce, ap_mac, sta_mac)
    computed_mic = compute_mic(ptk, eapol_frame, wpa_version)
    return computed_mic == mic_to_check


def format_hccapx(essid: str, ap_mac: str, sta_mac: str,
                  anonce: bytes, snonce: bytes,
                  eapol_frame: bytes, version: int = 2) -> str:
    """Output hashcat mode 22000 compatible hash line.
    Format: WPA*02*MIC*AP_MAC*STA_MAC*ESSID*ANonce*SNonce*EAPOL*...
    """
    import base64
    mic = eapol_frame[81:81 + 16]
    return (
        f"WPA*{version:02d}*"
        f"{mic.hex()}*"
        f"{ap_mac}*"
        f"{sta_mac}*"
        f"{essid}*"
        f"{anonce.hex()}*"
        f"{snonce.hex()}*"
        f"{base64.b64encode(eapol_frame).decode()}"
    )


def format_pmkid_hash(pmkid: bytes, ap_mac: str, sta_mac: str, essid: str) -> str:
    """Output hashcat mode 22000 compatible PMKID hash line."""
    return f"WPA*02*{pmkid.hex()}*{ap_mac}*{sta_mac}*{essid}***"


def wep_key_from_bytes(key_bytes: bytes) -> str:
    """Convert WEP key bytes to hex or ASCII string."""
    if len(key_bytes) in (5, 13):
        try:
            return key_bytes.decode("ascii")
        except UnicodeDecodeError:
            pass
    return key_bytes.hex()


def wps_pin_checksum(pin_7digits: int) -> int:
    """Compute WPS PIN checksum digit (the 8th digit)."""
    accum = 0
    pin = pin_7digits
    for i in range(7):
        accum += 3 * (pin % 10) if i % 2 == 0 else pin % 10
        pin //= 10
    return (10 - accum % 10) % 10


def make_wps_pin(pin_7digits: int) -> str:
    """Return 8-digit WPS PIN string with checksum."""
    return f"{pin_7digits:07d}{wps_pin_checksum(pin_7digits)}"
