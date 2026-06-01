"""
Abstract I/O adapter layer.
Unified interface for packet send/receive, supporting:
  - scapy (Python-based, cross-platform)
  - native tools (aircrack-ng/hcxtools bridge)
  - pcap file (offline simulation / dry-run)
"""
from abc import ABC, abstractmethod
from typing import Optional, Iterator, Callable
from dataclasses import dataclass
from collections import deque


@dataclass
class Packet:
    raw: bytes
    src: str = ""
    dst: str = ""
    bssid: str = ""
    timestamp: float = 0
    frame_type: int = 0
    frame_subtype: int = 0


class PacketIO(ABC):
    """Abstract interface for packet I/O."""

    @abstractmethod
    def send(self, packet: bytes, iface: str = "") -> bool:
        ...

    @abstractmethod
    def recv(self, timeout: float = 1.0) -> Optional[Packet]:
        ...

    @abstractmethod
    def set_channel(self, channel: int, iface: str = "") -> bool:
        ...

    @abstractmethod
    def close(self):
        ...

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class ScapyIO(PacketIO):
    """scapy-based packet I/O. Good for prototyping, less reliable at high rates."""

    def __init__(self, iface: str = ""):
        self.iface = iface
        self._socket = None
        try:
            from scapy.all import conf
            if iface:
                conf.iface = iface
        except ImportError:
            pass

    def send(self, packet: bytes, iface: str = "") -> bool:
        try:
            from scapy.all import sendp, RadioTap
            # Wrap raw bytes or send as raw socket
            import socket
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            s.bind((iface or self.iface, 0))
            s.send(packet)
            s.close()
            return True
        except Exception:
            return False

    def recv(self, timeout: float = 1.0) -> Optional[Packet]:
        try:
            from scapy.all import sniff
            pkts = sniff(count=1, timeout=timeout, iface=self.iface or None,
                         monitor=True)
            if pkts:
                p = pkts[0]
                return Packet(raw=bytes(p))
        except Exception:
            pass
        return None

    def set_channel(self, channel: int, iface: str = "") -> bool:
        import subprocess
        try:
            subprocess.run(
                ["iwconfig", iface or self.iface, "channel", str(channel)],
                capture_output=True, timeout=5
            )
            return True
        except Exception:
            return False

    def close(self):
        pass


class PcapFileIO(PacketIO):
    """Read from pcap file — for offline testing / dry-run mode."""

    def __init__(self, pcap_path: str):
        self._reader = None
        self.pcap_path = pcap_path

    def send(self, packet: bytes, iface: str = "") -> bool:
        # No-op: can't inject into a file
        return False

    def recv(self, timeout: float = 1.0) -> Optional[Packet]:
        if self._reader is None:
            from utils.pcap import PcapReader
            self._reader = PcapReader(self.pcap_path)
            self._reader.__enter__()
        try:
            frame = self._reader.read_packet()
            if frame:
                return Packet(
                    raw=frame.raw, src=frame.src, dst=frame.dst,
                    bssid=frame.bssid, timestamp=frame.timestamp,
                    frame_type=frame.frame_type,
                    frame_subtype=frame.frame_subtype
                )
        except Exception:
            pass
        return None

    def set_channel(self, channel: int, iface: str = "") -> bool:
        return True  # no-op

    def close(self):
        if self._reader:
            try:
                self._reader.__exit__(None, None, None)
            except Exception:
                pass


class NativeBridgeIO(PacketIO):
    """Delegates to aircrack-ng/hcxtools for capture, scapy or raw socket for injection."""

    def __init__(self, iface: str):
        self.iface = iface
        self._scapy = ScapyIO(iface)

    def send(self, packet: bytes, iface: str = "") -> bool:
        return self._scapy.send(packet, iface)

    def recv(self, timeout: float = 1.0) -> Optional[Packet]:
        return self._scapy.recv(timeout)

    def set_channel(self, channel: int, iface: str = "") -> bool:
        return self._scapy.set_channel(channel, iface)

    def close(self):
        self._scapy.close()


def create_io(backend: str = "auto", iface: str = "",
              pcap_path: str = "") -> PacketIO:
    """Factory: pick the right I/O backend."""
    import shutil

    if pcap_path:
        return PcapFileIO(pcap_path)

    if backend == "scapy":
        return ScapyIO(iface)
    elif backend == "native":
        return NativeBridgeIO(iface)
    elif backend == "auto":
        if shutil.which("hcxdumptool"):
            return NativeBridgeIO(iface)
        return ScapyIO(iface)
    else:
        return ScapyIO(iface)


class HotScanBuffer:
    """In-memory hot data buffer with periodic snapshot to SQLite.
    Uses deque for live scan results; flushes to db on checkpoint.
    """

    def __init__(self, maxlen: int = 500):
        self._networks: dict[str, dict] = {}
        self._history = deque(maxlen=maxlen)
        self._session_id = None

    def start_session(self):
        from utils.db import create_session
        self._session_id = create_session()

    def upsert(self, bssid: str, **kwargs):
        now = __import__("time").time()
        if bssid not in self._networks:
            self._networks[bssid] = {"bssid": bssid, "first_seen": now}
        self._networks[bssid].update(kwargs)
        self._networks[bssid]["last_seen"] = now
        self._history.append({**self._networks[bssid]})

    def get_networks(self, sort_by: str = "signal") -> list[dict]:
        nets = list(self._networks.values())
        if sort_by == "signal":
            nets.sort(key=lambda n: n.get("signal", -100), reverse=True)
        elif sort_by == "channel":
            nets.sort(key=lambda n: n.get("channel", 0))
        return nets

    def snapshot(self):
        """Flush current scan data to SQLite."""
        if not self._session_id:
            self.start_session()
        from utils.db import save_network
        for bssid, net in self._networks.items():
            save_network(
                session_id=self._session_id,
                bssid=bssid,
                essid=net.get("essid", ""),
                channel=net.get("channel", 0),
                signal=net.get("signal", -100),
                encryption=net.get("encryption", ""),
                vendor=net.get("vendor", "")
            )

    def clear(self):
        self._networks.clear()
        self._history.clear()
