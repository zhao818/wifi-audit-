"""
PCAP file parsing utilities.
Read/write pcap/pcapng, extract EAPOL/beacon/probe frames.
Supports both live capture and offline file-based analysis (dry-run mode).
"""
import struct
import os
import time
from collections import namedtuple
from typing import Optional, Iterator

# Minimal pcap parsing — avoids scapy dependency for analysis mode
PCAP_GLOBAL_HEADER = struct.Struct("<IHHiIII")
PCAP_PACKET_HEADER = struct.Struct("<IIII")
RADIOTAP_HEADER_FMT = "<BBH"

EAPOL_ETHERTYPE = 0x888E
WPA_ETHERTYPE = 0x888E

Frame = namedtuple("Frame", [
    "timestamp", "src", "dst", "bssid", "frame_type", "frame_subtype",
    "channel", "signal_dbm", "raw", "size"
])


class PcapReader:
    """Minimal pcap/pcapng reader for 802.11 frames."""

    def __init__(self, path: str):
        self.path = path
        self._f = None
        self._linktype = 0
        self._endian = "<"
        self._is_pcapng = False

    def __enter__(self):
        self._f = open(self.path, "rb")
        magic = self._f.read(4)
        self._f.seek(0)

        if magic == b"\xd4\xc3\xb2\xa1":
            self._endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            self._endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            self._is_pcapng = True
        else:
            raise ValueError(f"Unknown pcap format: {magic.hex()}")

        if not self._is_pcapng:
            header = self._f.read(24)
            self._linktype = struct.unpack(f"{self._endian}IHHiIII", header)[6]
        else:
            self._linktype = 127  # IEEE802_11_RADIOTAP

        return self

    def __exit__(self, *args):
        if self._f:
            self._f.close()

    def frames(self) -> Iterator[Frame]:
        """Yield parsed 802.11 frames."""
        while True:
            if self._is_pcapng:
                frame = self._read_pcapng_packet()
            else:
                frame = self._read_pcap_packet()
            if frame is None:
                break
            yield frame

    def _read_pcap_packet(self) -> Optional[Frame]:
        hdr = self._f.read(16)
        if len(hdr) < 16:
            return None
        ts_sec, ts_usec, incl_len, _ = struct.unpack(
            f"{self._endian}IIII", hdr
        )
        data = self._f.read(incl_len)
        if len(data) < incl_len:
            return None
        return self._parse_80211(data, ts_sec + ts_usec / 1e6)

    def _read_pcapng_packet(self) -> Optional[Frame]:
        block_type = self._f.read(4)
        if len(block_type) < 4:
            return None
        bt = struct.unpack("<I", block_type)[0]
        block_len = struct.unpack("<I", self._f.read(4))[0]

        if bt == 0x00000006:  # Enhanced Packet Block
            self._f.read(4)  # interface_id
            ts_hi = struct.unpack("<I", self._f.read(4))[0]
            ts_lo = struct.unpack("<I", self._f.read(4))[0]
            ts = ts_hi + ts_lo / 1e9
            cap_len = struct.unpack("<I", self._f.read(4))[0]
            pkt_len = struct.unpack("<I", self._f.read(4))[0]
            data = self._f.read(cap_len)
            self._f.read(block_len - 36 - cap_len)  # skip padding/options
            return self._parse_80211(data, ts)
        else:
            self._f.read(block_len - 8)
            return self.read_packet()

    def read_packet(self) -> Optional[Frame]:
        """Read next packet (delegates to appropriate reader)."""
        if self._is_pcapng:
            return self._read_pcapng_packet()
        return self._read_pcap_packet()

    def _parse_80211(self, data: bytes, ts: float) -> Frame:
        """Parse a raw 802.11 frame (with possible radiotap header)."""
        signal = 0
        channel = 0
        offset = 0

        # Radiotap header
        if len(data) > 4 and data[0] == 0x00:
            try:
                rt_ver, _pad, rt_len = struct.unpack_from("<BBH", data)
                offset = rt_len
            except struct.error:
                pass

        if len(data) < offset + 2:
            return Frame(ts, "", "", "", -1, -1, 0, signal, data, len(data))

        fc = struct.unpack_from("<H", data, offset)[0]
        frame_type = (fc >> 2) & 0x03
        frame_subtype = (fc >> 4) & 0x0F

        src = dst = bssid = ""

        try:
            # Parse MAC addresses based on frame type
            mac_offset = offset + 4
            if frame_type == 0:  # Management
                if len(data) >= mac_offset + 18:
                    dst = _mac_str(data[mac_offset:mac_offset + 6])
                    src = _mac_str(data[mac_offset + 6:mac_offset + 12])
                    bssid = _mac_str(data[mac_offset + 12:mac_offset + 18])
            elif frame_type == 2:  # Data
                if len(data) >= mac_offset + 18:
                    dst = _mac_str(data[mac_offset:mac_offset + 6])
                    src = _mac_str(data[mac_offset + 10:mac_offset + 16])
                    bssid = _mac_str(data[mac_offset + 4:mac_offset + 10])
        except (IndexError, struct.error):
            pass

        return Frame(ts, src, dst, bssid, frame_type, frame_subtype,
                     channel, signal, data, len(data))


def extract_eapol_frames(pcap_path: str) -> list[tuple[str, str, bytes]]:
    """Extract EAPOL frames from a pcap. Returns [(src, dst, raw_frame), ...]."""
    result = []
    try:
        from scapy.all import rdpcap
        from scapy.layers.dot11 import Dot11
    except ImportError:
        # Fallback to raw parsing
        with PcapReader(pcap_path) as reader:
            for frame in reader.frames():
                if frame.frame_type == 2 and len(frame.raw) > 100:
                    # Check for EAPOL ethertype in LLC header
                    llc_offset = _find_llc_offset(frame.raw)
                    if llc_offset > 0:
                        ethertype = struct.unpack_from(">H", frame.raw, llc_offset)[0]
                        if ethertype == EAPOL_ETHERTYPE:
                            result.append((frame.src, frame.dst, frame.raw))
        return result

    packets = rdpcap(pcap_path)
    for pkt in packets:
        if pkt.haslayer("EAPOL"):
            src = dst = ""
            if pkt.haslayer(Dot11):
                src = pkt[Dot11].addr2 or ""
                dst = pkt[Dot11].addr1 or ""
            raw = bytes(pkt)
            result.append((src, dst, raw))
    return result


def extract_beacons(pcap_path: str) -> list[dict]:
    """Extract beacon frames from a pcap. Returns list of network info dicts."""
    networks = {}
    try:
        from scapy.all import rdpcap
        from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt
    except ImportError:
        return list(networks.values())

    packets = rdpcap(pcap_path)
    for pkt in packets:
        if pkt.haslayer(Dot11Beacon):
            dot11 = pkt[Dot11]
            beacon = pkt[Dot11Beacon]
            bssid = dot11.addr3 or dot11.addr2 or ""
            if not bssid or bssid in networks:
                continue

            info = {
                "bssid": bssid,
                "essid": beacon.info.decode("utf-8", errors="replace") if beacon.info else "",
                "channel": _get_channel_from_pkt(pkt),
                "signal": getattr(pkt, "dBm_AntSignal", 0),
            }

            # Determine encryption from RSN / WPA IEs
            info["encryption"] = "OPEN"
            if pkt.haslayer("RSN"):
                info["encryption"] = "WPA2"
            elif any(elt.ID == 221 for elt in pkt.getlayer("Dot11Elt") if hasattr(elt, "ID")):
                info["encryption"] = "WPA"

            # Also check for WPA IE (ID 221)
            try:
                for elt in pkt.iterpayloads():
                    if hasattr(elt, "ID") and elt.ID == 221:
                        if b"\x00P\xf2\x01" in bytes(elt.info or b""):
                            info["encryption"] = "WPA"
            except Exception:
                pass

            networks[bssid] = info

    return list(networks.values())


def write_pcap(frames: list[bytes], path: str):
    """Write raw frames to a pcap file."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        t = int(time.time())
        for frame in frames:
            f.write(struct.pack("<IIII", t, 0, len(frame), len(frame)))
            f.write(frame)


def _mac_str(ba: bytes) -> str:
    return ":".join(f"{b:02x}" for b in ba[:6])


def _find_llc_offset(data: bytes) -> int:
    """Find LLC/SNAP header offset after radiotap + 802.11 header."""
    # Skip radiotap
    offset = 0
    if len(data) > 4 and data[0] == 0x00:
        offset = struct.unpack_from("<H", data, 2)[0]

    # 802.11 header is 24-30 bytes depending on flags
    fc = struct.unpack_from("<H", data, offset)[0]
    if (fc >> 2) & 0x03 == 2:  # Data frame
        to_ds = (fc >> 8) & 0x01
        from_ds = (fc >> 9) & 0x01
        hdr_len = 24
        if to_ds and from_ds:
            hdr_len = 30
        elif to_ds or from_ds:
            hdr_len = 24
        return offset + hdr_len
    return -1


def _get_channel_from_pkt(pkt) -> int:
    """Extract channel from Dot11Elt DSset or RadioTap."""
    try:
        for elt in pkt.iterpayloads():
            if hasattr(elt, "ID") and elt.ID == 3:
                return ord(elt.info[:1]) if elt.info else 0
    except Exception:
        pass
    return 0
