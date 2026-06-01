"""
Wireless interface management.
Monitor mode toggle, channel control, capability detection.
"""
import subprocess
import shutil
import os
import re
import time
import platform
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class InterfaceInfo:
    name: str
    mac: str = ""
    chipset: str = ""
    driver: str = ""
    monitor_supported: bool = False
    injection_supported: bool = False
    pmkid_supported: bool = False
    wps_supported: bool = False
    bands_5ghz: bool = False
    current_mode: str = "managed"


@dataclass
class CapabilityReport:
    interface: InterfaceInfo
    monitor: bool = False
    injection: bool = False
    pmkid: bool = False
    wps_pin: bool = False
    band_5ghz: bool = False
    native_tools: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


def get_interfaces() -> list[InterfaceInfo]:
    """List all wireless interfaces. Cross-platform (Linux/Windows)."""
    if os.name == "nt" or platform.system() == "Windows":
        return _get_interfaces_windows()
    return _get_interfaces_linux()


def _get_interfaces_windows() -> list[InterfaceInfo]:
    """Detect WiFi interfaces on Windows via netsh."""
    interfaces = []
    output = _run(["netsh", "wlan", "show", "interfaces"], silent=True)
    if not output:
        return interfaces

    current_iface = {"name": "", "mac": "", "state": ""}
    for line in output.split("\n"):
        line = line.strip()
        if ":" not in line:
            if current_iface["name"]:
                interfaces.append(InterfaceInfo(
                    name=current_iface["name"],
                    mac=current_iface["mac"]
                ))
                current_iface = {"name": "", "mac": "", "state": ""}
            continue

        key, _, val = line.partition(":")
        key, val = key.strip(), val.strip()
        if key == "名称" or key == "Name":
            current_iface["name"] = val
        elif key == "物理地址" or key == "Physical address":
            current_iface["mac"] = val.lower()
        elif key == "状态" or key == "State":
            current_iface["state"] = val

    if current_iface["name"]:
        interfaces.append(InterfaceInfo(
            name=current_iface["name"],
            mac=current_iface["mac"]
        ))

    # If netsh didn't return results, try ipconfig
    if not interfaces:
        output = _run(["ipconfig"], silent=True)
        if output:
            for m in re.finditer(r"无线局域网适配器\s+(\S+)|Wireless LAN adapter\s+(\S+)", output):
                name = m.group(1) or m.group(2)
                mac_match = re.search(r"物理地址[.:]\s*([0-9A-Fa-f-]{17})|Physical Address[.:]\s*([0-9A-Fa-f-]{17})", output)
                mac = ""
                if mac_match:
                    mac = (mac_match.group(1) or mac_match.group(2)).replace("-", ":").lower()
                interfaces.append(InterfaceInfo(name=name, mac=mac))

    if not interfaces:
        # Fallback: use the Intel AX201 name from netsh wlan show interfaces output
        for m in re.finditer(r"(?:Name|名称)\s*:\s*(.+)", output):
            interfaces.append(InterfaceInfo(name=m.group(1).strip()))

    return interfaces


def _get_interfaces_linux() -> list[InterfaceInfo]:
    """Detect WiFi interfaces on Linux via iwconfig/iw."""
    interfaces = []
    output = _run(["iwconfig"], silent=True)
    if not output:
        output = _run(["iw", "dev"], silent=True)
        if output:
            for line in output.split("\n"):
                if "Interface" in line:
                    name = line.strip().split()[-1]
                    interfaces.append(InterfaceInfo(name=name))
        return interfaces

    for block in output.split("\n\n"):
        if not block.strip() or "no wireless" in block.lower():
            continue
        name = block.split()[0]
        info = InterfaceInfo(name=name)
        mac_match = re.search(r"Access Point:\s*([0-9A-Fa-f:]{17})", block)
        if not mac_match:
            mac_match = re.search(r"([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})", name + " " + block)
        if mac_match:
            info.mac = mac_match.group(1).lower()
        interfaces.append(info)
    return interfaces


def detect_capabilities(iface: str) -> CapabilityReport:
    """Detect hardware capabilities for an interface."""
    info = InterfaceInfo(name=iface)
    report = CapabilityReport(interface=info)
    warnings = []

    # Check chipset / driver
    chipset_output = _run(["ethtool", "-i", iface], silent=True)
    if chipset_output:
        for line in chipset_output.split("\n"):
            if "driver:" in line:
                info.driver = line.split(":")[-1].strip()
            if "bus-info:" in line:
                info.chipset = line.split(":")[-1].strip()

    if not info.driver:
        # Try sysfs
        driver_link = f"/sys/class/net/{iface}/device/driver"
        if os.path.exists(driver_link):
            info.driver = os.path.basename(os.readlink(driver_link))

    # Check monitor mode support
    if info.driver in ("ath9k", "ath9k_htc", "ath10k", "ath11k",
                        "rtl88x2bu", "rtl88x2cu", "rtl8187", "rt2800usb",
                        "mt76", "mt7601u", "iwlwifi", "brcmfmac"):
        info.monitor_supported = True
        info.injection_supported = True
    elif info.driver:
        # Some drivers support monitor but not injection
        info.monitor_supported = info.driver not in ("r8188eu",)

    # Check chipset-specific capabilities
    if info.chipset and any(c in info.chipset.lower() for c in
        ("rtl8812", "rtl8814", "rtl88x2bu", "mt76", "ath10k", "ath11k", "iwlwifi")):
        if "ath" in info.chipset.lower() or "mt76" in info.chipset.lower():
            info.pmkid_supported = True

    # 5GHz band support
    phy_output = _run(["iw", "phy", _phy_for_iface(iface), "info"], silent=True)
    if phy_output and "5180 MHz" in phy_output:
        info.bands_5ghz = True
        report.band_5ghz = True

    # WPS support (reaver/wash available)
    if shutil.which("reaver") or shutil.which("wash"):
        report.wps_pin = True

    report.monitor = info.monitor_supported
    report.injection = info.injection_supported
    report.pmkid = info.pmkid_supported

    # Native tool availability
    report.native_tools = _detect_native_tools()

    # Warnings
    if not report.monitor:
        warnings.append(f"Interface {iface} may not support monitor mode")
    if not report.injection:
        warnings.append("Packet injection may not be supported — deauth/PMKID capture may fail")
    if not report.native_tools.get("aircrack_ng"):
        warnings.append("aircrack-ng not found — install for reliable WPA/WEP cracking")
    if not report.native_tools.get("hashcat"):
        warnings.append("hashcat not found — GPU cracking unavailable")
    report.warnings = warnings

    return report


def enable_monitor_mode(iface: str) -> Optional[str]:
    """Enable monitor mode. Returns monitor interface name or None."""
    original_iface = iface

    # Try airmon-ng first (most reliable)
    if shutil.which("airmon-ng"):
        _run(["airmon-ng", "check", "kill"], silent=True)
        result = _run(["airmon-ng", "start", iface])
        if result:
            for line in result.split("\n"):
                if "monitor mode enabled" in line.lower():
                    m = re.search(r"on\s+(\S+)", line)
                    if m:
                        return m.group(1)
                if "(monitor mode enabled" in line.lower():
                    return iface + "mon"

    # Fallback: iw
    _run(["ip", "link", "set", iface, "down"], silent=True)
    _run(["iw", iface, "set", "type", "monitor"], silent=True)
    _run(["ip", "link", "set", iface, "up"], silent=True)
    time.sleep(0.5)

    # Verify
    verify = _run(["iwconfig", iface], silent=True)
    if verify and "Mode:Monitor" in verify:
        return iface

    # Try iwconfig
    _run(["iwconfig", iface, "mode", "monitor"], silent=True)
    _run(["ip", "link", "set", iface, "up"], silent=True)
    time.sleep(0.5)

    verify = _run(["iwconfig", iface], silent=True)
    if verify and "Mode:Monitor" in verify:
        return iface

    return None


def disable_monitor_mode(iface: str):
    """Restore managed mode."""
    _run(["airmon-ng", "stop", iface], silent=True)
    _run(["ip", "link", "set", iface, "down"], silent=True)
    _run(["iw", iface, "set", "type", "managed"], silent=True)
    _run(["ip", "link", "set", iface, "up"], silent=True)
    _run(["systemctl", "restart", "NetworkManager"], silent=True)


def set_channel(iface: str, channel: int):
    """Set interface to a specific channel."""
    _run(["iwconfig", iface, "channel", str(channel)], silent=True)


def _phy_for_iface(iface: str) -> str:
    """Map interface name to phy number."""
    result = _run(["iw", "dev", iface, "info"], silent=True)
    if result:
        m = re.search(r"wiphy\s+(\d+)", result)
        if m:
            return f"phy{m.group(1)}"
    return "phy0"


def _detect_native_tools() -> dict:
    """Check which native tools are available on the system."""
    tools = {
        "aircrack_ng", "airmon_ng", "airodump_ng", "aireplay_ng",
        "hashcat", "hcxdumptool", "hcxpcapngtool", "reaver", "wash"
    }
    result = {}
    for tool in sorted(tools):
        result[tool] = shutil.which(tool) is not None
    return result


def _run(cmd: list, silent: bool = True, timeout: int = 10) -> str:
    """Run a command and return stdout, or '' on failure."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout + p.stderr
    except Exception:
        return ""
