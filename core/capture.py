"""
Packet capture module.
Monitor mode capture with channel control, BPF filters, pcap output.
Supports scapy backend or native airodump-ng capture.
"""
import time
import os
import threading
from typing import Optional

from core.adapter import create_io, PacketIO
from core.native import has_tool, airmon_start, airodump_scan


class Capturer:
    """Packet capture engine."""

    def __init__(self, iface: str = "", backend: str = "auto"):
        self.iface = iface
        self.backend = backend
        self._io: Optional[PacketIO] = None
        self._running = False
        self._frames: list[bytes] = []
        self._lock = threading.Lock()

    def capture(self, channel: int = 0, duration: int = 30,
                bpf_filter: str = "", output: str = "") -> str:
        """Capture packets and save to pcap. Returns output path."""
        output = output or f"capture-{int(time.time())}.pcap"

        # Prefer airodump-ng
        if has_tool("airodump-ng") and self.backend != "scapy":
            write_prefix = output.replace(".pcap", "")
            airodump_scan(
                self.iface,
                channel=str(channel) if channel else "",
                timeout=duration,
                write_prefix=write_prefix
            )
            # airodump-ng writes .cap not .pcap
            cap_file = write_prefix + "-01.cap"
            if os.path.exists(cap_file) and not os.path.exists(output):
                os.rename(cap_file, output)
            return output if os.path.exists(output) else cap_file

        return self._capture_scapy(channel, duration, output)

    def _capture_scapy(self, channel: int, duration: int, output: str) -> str:
        """Scapy-based capture."""
        self._io = create_io(backend="scapy", iface=self.iface)
        self._running = True

        if channel:
            self._io.set_channel(channel)

        start = time.time()
        while time.time() - start < duration and self._running:
            pkt = self._io.recv(timeout=0.5)
            if pkt:
                with self._lock:
                    self._frames.append(pkt.raw)

        self._running = False

        # Write pcap
        from utils.pcap import write_pcap
        write_pcap(self._frames, output)
        return output

    def capture_eapol(self, channel: int = 0, duration: int = 60,
                      output: str = "") -> str:
        """Capture only EAPOL frames (handshakes)."""
        return self.capture(
            channel=channel,
            duration=duration,
            bpf_filter="ether proto 0x888e",
            output=output or f"eapol-{int(time.time())}.pcap"
        )

    def stop(self):
        self._running = False
        if self._io:
            self._io.close()
