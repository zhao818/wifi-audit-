"""
WiFi network scanner.
Channel hopping, beacon parsing, vendor lookup, live display.
"""
import os
import time
import threading
import struct
import re
from collections import deque
from typing import Optional
from dataclasses import dataclass

try:
    from rich.live import Live
    from rich.table import Table
    from rich.console import Console
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

from core.adapter import HotScanBuffer, create_io, PacketIO
from core.native import has_tool, airodump_scan


CHANNELS_24GHZ = list(range(1, 14))
CHANNELS_5GHZ = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112,
                 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]

# OUI vendor lookup (common prefixes)
VENDOR_MAP = {
    "00:1A:11": "Apple", "00:1E:C2": "Apple", "00:25:00": "Apple",
    "00:26:BB": "Apple", "00:03:93": "Apple", "00:26:B0": "Apple",
    "C0:25:06": "AVM", "BC:05:43": "AVM",
    "00:1D:7E": "Cisco", "00:1B:D5": "Cisco", "00:23:EB": "Cisco",
    "00:1E:E5": "Cisco", "58:97:BD": "Cisco",
    "80:37:73": "Netgear", "00:24:B2": "Netgear", "20:4E:7F": "Netgear",
    "9C:3D:CF": "Netgear",
    "00:23:69": "Samsung", "00:26:5C": "Samsung", "50:01:BB": "Samsung",
    "00:1C:DF": "Belkin", "94:10:3E": "Belkin",
    "00:22:75": "D-Link", "00:26:5A": "D-Link", "00:1C:F0": "D-Link",
    "D8:47:10": "TP-Link", "00:27:19": "TP-Link", "00:25:86": "TP-Link",
    "FC:EC:DA": "Ubiquiti", "00:15:6D": "Ubiquiti",
    "DC:9F:DB": "Xiaomi", "28:6C:07": "Xiaomi", "50:64:2B": "Xiaomi",
    "B0:68:E6": "Huawei", "00:25:9E": "Huawei",
    "00:08:22": "Nokia", "4C:5E:0C": "Nokia",
    "00:0C:CE": "Asus", "00:23:54": "Asus",
    "E4:5F:01": "Raspberry Pi",
    "00:1A:1E": "Intel", "00:1B:77": "Intel",
    "00:16:EA": "Zyxel",
    "00:17:3F": "Buffalo",
    "00:18:E7": "Linksys",
    "00:19:E0": "Tenda",
    "00:1A:70": "Meraki",
    "AC:84:C6": "Sony",
}


def lookup_vendor(bssid: str) -> str:
    """Look up vendor by OUI prefix (first 3 bytes)."""
    prefix = bssid.upper()[:8]
    return VENDOR_MAP.get(prefix, "")


def _determine_encryption(rsn: bool, wpa: bool, privacy: bool) -> str:
    if rsn:
        return "WPA2"
    if wpa:
        return "WPA"
    if privacy:
        return "WEP"
    return "OPEN"


class Scanner:
    """WiFi network scanner with live display."""

    def __init__(self, iface: str = "", backend: str = "auto",
                 band: str = "all", hop_interval: float = 0.3):
        self.iface = iface
        self.backend = backend
        self.band = band
        self.hop_interval = hop_interval
        self.buffer = HotScanBuffer()
        self._running = False
        self._thread = None
        self._io: Optional[PacketIO] = None

    def scan(self, duration: int = 30, output: str = "") -> list[dict]:
        """Scan for networks. Returns list of network dicts."""
        self.buffer.start_session()

        try:
            # Windows: use netsh for scanning
            if os.name == "nt":
                return self._scan_windows()

            # Prefer airodump-ng for reliability
            if has_tool("airodump-ng") and self.backend != "scapy":
                return self._scan_native(duration, output)
            return self._scan_scapy(duration)
        except Exception as e:
            from utils.wireless import get_interfaces
            ifaces = get_interfaces()
            if not ifaces:
                print(f"Error: No wireless interfaces found. Available interfaces:")
                import subprocess
                r = subprocess.run(["ip", "link", "show"], capture_output=True, text=True)
                for line in r.stdout.split("\n"):
                    if "mtu" in line:
                        print(f"  {line.strip()}")
                print("\nThis tool requires a wireless adapter with monitor mode support.")
                print("On WSL2: attach a USB WiFi adapter via usbipd.")
            else:
                print(f"Error scanning: {e}")
            return []

    def _scan_windows(self) -> list[dict]:
        """Windows-native scan via netsh wlan show networks mode=bssid."""
        import subprocess
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
        output = result.stdout

        nets = []
        current = {}
        for line in output.split("\n"):
            stripped = line.strip()
            if not stripped:
                continue

            # SSID: starts with "SSID X :"
            m = re.match(r"^SSID\s+\d+\s*:\s*(.*)", stripped)
            if m:
                if current and current.get("bssid"):
                    current["vendor"] = lookup_vendor(current.get("bssid", ""))
                    nets.append(dict(current))
                essid = m.group(1).strip()
                if essid == "":
                    essid = " "
                current = {"essid": essid}
                continue

            if not current:
                continue

            # Authentication
            m = re.match(r"(?:身份验证|Authentication)\s*:\s*(.*)", stripped)
            if m:
                current["encryption"] = m.group(1).strip()
                continue

            # Encryption
            m = re.match(r"(?:加密|Encryption)\s*:\s*(.*)", stripped)
            if m:
                enc = m.group(1).strip()
                if "CCMP" in enc or "AES" in enc:
                    current["encryption"] = "WPA2" if "WPA2" in current.get("encryption", "") else "WPA3" if "WPA3" in current.get("encryption", "") else "WPA2-CCMP"
                elif "TKIP" in enc:
                    current["encryption"] = "WPA-TKIP"
                elif "WEP" in enc:
                    current["encryption"] = "WEP"
                elif "None" in enc or "无" in enc:
                    if current.get("encryption", "").startswith("开放") or current.get("encryption", "").startswith("Open"):
                        current["encryption"] = "OPEN"
                continue

            # BSSID line: "    BSSID X                 : aa:bb:cc:dd:ee:ff"
            m = re.match(r"BSSID\s+\d+\s*:\s*([0-9A-Fa-f:]{17})", stripped)
            if m:
                if current.get("bssid"):
                    current["vendor"] = lookup_vendor(current.get("bssid", ""))
                    nets.append(dict(current))
                    current = {"essid": current.get("essid", "")}
                current["bssid"] = m.group(1).lower()
                continue

            # Signal
            m = re.match(r"(?:信号|Signal)\s*:\s*(\d+)%?", stripped)
            if m:
                pct = int(m.group(1))
                current["signal"] = max(-95, pct - 100)
                continue

            # Channel: "频道            : 6" or "Channel : 6"
            m = re.match(r"(?:频道|Channel)\s*:\s*(\d+)", stripped)
            if m:
                current["channel"] = int(m.group(1))
                continue

            # Band: "波段               : 2.4 GHz" or "Band : 2.4 GHz"
            m = re.match(r"(?:波段|Band)\s*:\s*(.+)", stripped)
            if m:
                band = m.group(1).strip()
                if "5" in band:
                    current["band"] = "5GHz"
                elif "2.4" in band:
                    current["band"] = "2.4GHz"
                continue

        if current and current.get("bssid"):
            current["vendor"] = lookup_vendor(current.get("bssid", ""))
            nets.append(dict(current))

        # Save to buffer
        for net in nets:
            self.buffer.upsert(
                net.get("bssid", ""),
                essid=net.get("essid", ""),
                channel=net.get("channel", 0),
                signal=net.get("signal", -100),
                encryption=net.get("encryption", ""),
                vendor=net.get("vendor", "")
            )

        self.buffer.snapshot()
        return nets

    def _scan_native(self, duration: int, output: str) -> list[dict]:
        """Use airodump-ng for scanning."""
        write_prefix = output or f"/tmp/wifi-audit-scan-{int(time.time())}"
        result = airodump_scan(
            self.iface,
            channel="1-13" if self.band == "2.4" else "",
            timeout=duration,
            write_prefix=write_prefix
        )

        # Parse CSV output
        csv_path = write_prefix + "-01.csv"
        nets = _parse_airodump_csv(csv_path) if _exists(csv_path) else []

        for net in nets:
            self.buffer.upsert(
                net["bssid"],
                essid=net.get("essid", ""),
                channel=net.get("channel", 0),
                signal=net.get("signal", -100),
                encryption=net.get("encryption", ""),
                vendor=lookup_vendor(net["bssid"])
            )

        self.buffer.snapshot()
        return self.buffer.get_networks()

    def scan_scapy_monitor(self, duration: int = 30) -> list[dict]:
        """Scapy-based monitor mode scan on Windows with Npcap."""
        self._running = True
        self.buffer.start_session()

        try:
            from scapy.all import sniff, Dot11, Dot11Beacon
        except ImportError:
            print("scapy not installed. Run: pip install scapy")
            return []

        print(f"Scanning in monitor mode on {self.iface} for {duration}s...")
        print("(This requires Npcap with 'Support raw 802.11 traffic')")

        start = time.time()

        def handle_pkt(pkt):
            if not self._running:
                return False
            try:
                if pkt.haslayer(Dot11Beacon):
                    dot11 = pkt[Dot11]
                    bssid = (dot11.addr3 or dot11.addr2 or "").lower()
                    if not bssid:
                        return
                    essid = pkt[Dot11Beacon].info.decode("utf-8", errors="replace") if pkt[Dot11Beacon].info else ""
                    self.buffer.upsert(bssid, essid=essid, vendor=lookup_vendor(bssid))
            except Exception:
                pass

        try:
            sniff(iface=self.iface, prn=handle_pkt, timeout=duration,
                  monitor=True, store=False)
        except Exception as e:
            print(f"Monitor mode scan failed: {e}")
            print("Try: pip install scapy (with Npcap installed)")

        self._running = False
        self.buffer.snapshot()
        return self.buffer.get_networks()

    def _scan_scapy(self, duration: int) -> list[dict]:
        """Use scapy for scanning."""
        self._running = True
        self._io = create_io(backend="scapy", iface=self.iface)

        channels = CHANNELS_24GHZ
        if self.band == "5":
            channels = CHANNELS_5GHZ
        elif self.band == "all":
            channels = CHANNELS_24GHZ + CHANNELS_5GHZ

        def hop():
            while self._running:
                for ch in channels:
                    if not self._running:
                        break
                    if self._io:
                        self._io.set_channel(ch)
                    time.sleep(self.hop_interval)

        self._thread = threading.Thread(target=hop, daemon=True)
        self._thread.start()

        start = time.time()
        while time.time() - start < duration and self._running:
            pkt = self._io.recv(timeout=0.5) if self._io else None
            if pkt and pkt.frame_type == 0 and pkt.frame_subtype == 8:
                bssid = pkt.bssid
                if bssid:
                    self.buffer.upsert(bssid, vendor=lookup_vendor(bssid))

        self._running = False
        self.buffer.snapshot()
        return self.buffer.get_networks()

    def stop(self):
        self._running = False
        self.buffer.snapshot()
        if self._io:
            self._io.close()

    def live_display(self, console: Optional["Console"] = None):
        """Run a live-updating Rich table display."""
        if not HAS_RICH:
            print("Rich not installed. Install with: pip install rich")
            return

        from rich.live import Live
        from rich.table import Table

        console = console or Console()
        self.buffer.start_session()

        # Start scanning in background
        self._running = True
        self._io = create_io(backend=self.backend, iface=self.iface)

        channels = CHANNELS_24GHZ if self.band != "5" else CHANNELS_5GHZ

        def hop():
            while self._running:
                for ch in channels:
                    if not self._running:
                        break
                    if self._io:
                        self._io.set_channel(ch)
                    time.sleep(self.hop_interval)

        self._thread = threading.Thread(target=hop, daemon=True)
        self._thread.start()

        def gen_table():
            table = Table(title="WiFi Networks")
            table.add_column("BSSID", style="cyan")
            table.add_column("ESSID", style="green")
            table.add_column("CH", justify="right")
            table.add_column("SIG", justify="right")
            table.add_column("ENC", style="yellow")
            table.add_column("Vendor", style="magenta")

            nets = self.buffer.get_networks()
            for net in nets[:50]:
                sig = net.get("signal", -100)
                sig_style = "green" if sig > -50 else "yellow" if sig > -70 else "red"
                table.add_row(
                    net.get("bssid", ""),
                    net.get("essid", ""),
                    str(net.get("channel", "")),
                    f"[{sig_style}]{sig}[/]",
                    net.get("encryption", ""),
                    net.get("vendor", "")
                )
            return table

        try:
            with Live(gen_table(), console=console, refresh_per_second=2) as live:
                while self._running:
                    pkt = self._io.recv(timeout=0.3) if self._io else None
                    if pkt and pkt.frame_type == 0 and pkt.frame_subtype == 8:
                        bssid = pkt.bssid
                        if bssid:
                            self.buffer.upsert(bssid, vendor=lookup_vendor(bssid))
                    live.update(gen_table())
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def quick_scan(iface: str, duration: int = 15, band: str = "all") -> list[dict]:
    """Convenience: quick scan, return results."""
    s = Scanner(iface=iface, band=band)
    return s.scan(duration=duration)


def _parse_airodump_csv(path: str) -> list[dict]:
    """Parse airodump-ng CSV output."""
    import csv
    nets = []
    if not _exists(path):
        return nets
    try:
        with open(path) as f:
            in_networks = False
            reader = csv.reader(f)
            for row in reader:
                if not row or len(row) < 14:
                    continue
                if row[0].strip() == "BSSID":
                    in_networks = True
                    continue
                if row[0].strip().startswith("Station MAC"):
                    break
                if in_networks and ":" in row[0]:
                    try:
                        nets.append({
                            "bssid": row[0].strip(),
                            "channel": int(row[3].strip()) if row[3].strip() else 0,
                            "signal": int(row[8].strip()) if row[8].strip().lstrip("-").isdigit() else -100,
                            "encryption": row[5].strip() or "OPEN",
                            "essid": row[13].strip()
                        })
                    except (ValueError, IndexError):
                        continue
    except Exception:
        pass
    return nets


def _exists(path: str) -> bool:
    import os
    return os.path.exists(path)
