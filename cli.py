#!/usr/bin/env python3
"""
WiFi Security Audit & Password Recovery Tool
=============================================
Authorized security testing only — use only on networks you own or have
explicit written permission to test.

Capabilities: scan, capture, handshake/PMKID extraction, deauth,
WEP/WPA/WPA2 cracking, WPS PIN recovery, hashcat bridge.
"""
import sys
import os
import argparse
import time
import textwrap
import signal

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

LEGAL_BANNER = """
╔══════════════════════════════════════════════════════════════╗
║  WiFi Audit Tool — v1.0                                    ║
║  FOR AUTHORIZED SECURITY TESTING ONLY                      ║
║  Use only on networks you OWN or have WRITTEN PERMISSION   ║
║  Unauthorized use is ILLEGAL and may result in prosecution ║
╚══════════════════════════════════════════════════════════════╝
"""

DESTRUCTIVE_ACTIONS = {"deauth", "handshake", "pmkid", "wep", "wps", "attack"}


def print_banner():
    print(LEGAL_BANNER)


def print_capability_report(iface: str):
    from utils.wireless import detect_capabilities
    report = detect_capabilities(iface)

    print(f"\n  Interface: {iface}")
    print(f"  Driver: {report.interface.driver or 'unknown'}")
    print(f"  Chipset: {report.interface.chipset or 'unknown'}")
    print(f"  Monitor Mode: {'Yes' if report.monitor else 'No'}")
    print(f"  Packet Injection: {'Yes' if report.injection else 'No'}")
    print(f"  PMKID Support: {'Yes' if report.pmkid else 'No'}")
    print(f"  5GHz Band: {'Yes' if report.band_5ghz else 'No'}")
    print(f"  WPS Attack: {'Yes' if report.wps_pin else 'No'}")

    print("\n  Native Tools:")
    for tool, avail in sorted(report.native_tools.items()):
        status = f"{'Yes' if avail else 'No'}"
        print(f"    {tool}: {status}")

    if report.warnings:
        print(f"\n  Warnings:")
        for w in report.warnings:
            print(f"    ! {w}")

    print(f"\n  Supported Attack Vectors:")
    attacks = []
    if report.monitor:
        attacks.append("scan")
        attacks.append("capture")
    if report.injection:
        attacks.append("deauth")
    if report.pmkid:
        attacks.append("pmkid")
    if report.monitor and report.native_tools.get("aircrack_ng"):
        attacks.append("handshake")
        attacks.append("wep")
    if report.wps_pin:
        attacks.append("wps")
    if report.native_tools.get("hashcat") or True:
        attacks.append("crack")

    print(f"    {', '.join(attacks) if attacks else 'none (check driver/setup)'}")
    print()


def get_wireless_iface(specified: str = "") -> str:
    from utils.wireless import get_interfaces
    ifaces = get_interfaces()
    names = [i.name for i in ifaces]
    if specified and specified in names:
        return specified
    # Prefer first non-lo monitor-compatible interface
    for name in names:
        if name != "lo" and "mon" not in name.lower():
            return name
    if names:
        return names[0]
    return specified or "wlan0"


def require_target(args) -> str:
    """Enforce target BSSID/ESSID for destructive operations."""
    if not hasattr(args, "bssid") or not args.bssid:
        print("Error: --bssid <target> is required for this action.")
        print("Destructive operations (deauth, handshake, pmkid, wep, wps)")
        print("require an explicit target to prevent unauthorized access.")
        sys.exit(1)
    if args.bssid.strip().upper() == "FF:FF:FF:FF:FF:FF":
        print("Error: broadcast BSSID not allowed. Specify a specific target AP.")
        sys.exit(1)
    return args.bssid


def require_confirm(args, action: str):
    """Require --confirm flag for destructive operations."""
    if not hasattr(args, "confirm") or not args.confirm:
        print(f"\n{'='*60}")
        print(f"  DESTRUCTIVE ACTION: {action}")
        print(f"  This will actively interact with the target network.")
        print(f"  You must have authorization to test this network.")
        print(f"{'='*60}")
        print(f"\n  Re-run with --confirm --agree to proceed.")
        sys.exit(1)
    if not hasattr(args, "agree") or not args.agree:
        print("You must also pass --agree to acknowledge the legal notice.")
        sys.exit(1)


# -- Command handlers ---------------------------------------------------

def cmd_scan(args):
    """Scan for nearby WiFi networks."""
    iface = get_wireless_iface(getattr(args, "iface", ""))
    print(f"Scanning on {iface} ({args.band} band, {args.duration}s)...")

    from core.scanner import Scanner
    scanner = Scanner(iface=iface, band=args.band)

    if args.live:
        scanner.live_display()
    else:
        nets = scanner.scan(duration=args.duration, output=args.output)
        _print_scan_results(nets)


def _print_scan_results(nets: list):
    if not nets:
        print("No networks found.")
        return

    try:
        from rich.table import Table
        from rich.console import Console
        console = Console()
        table = Table(title=f"WiFi Networks ({len(nets)} found)")
        table.add_column("BSSID", style="cyan")
        table.add_column("ESSID", style="green")
        table.add_column("CH", justify="right")
        table.add_column("SIG", justify="right")
        table.add_column("ENC", style="yellow")
        table.add_column("Vendor", style="magenta")

        for net in nets[:100]:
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
        console.print(table)
    except ImportError:
        for net in nets:
            print(f"  {net.get('bssid','')}  {net.get('essid',''):20s}  "
                  f"CH:{net.get('channel','')}  SIG:{net.get('signal','')}  "
                  f"{net.get('encryption','')}  {net.get('vendor','')}")


def cmd_capture(args):
    """Capture raw packets."""
    iface = get_wireless_iface(getattr(args, "iface", ""))
    print(f"Capturing on {iface} ch={args.channel} for {args.duration}s...")

    from core.capture import Capturer
    cap = Capturer(iface=iface)
    output = cap.capture(channel=args.channel, duration=args.duration, output=args.output)
    print(f"Capture saved: {output} ({os.path.getsize(output)} bytes)")


def cmd_deauth(args):
    """Send deauth packets."""
    bssid = require_target(args)
    require_confirm(args, "Deauthentication Attack")
    iface = get_wireless_iface(getattr(args, "iface", ""))

    print(f"Deauth attack on {bssid} (client: {args.client}, count: {args.count})")

    from core.deauth import DeauthAttack
    attack = DeauthAttack(iface=iface)
    sent = attack.attack(bssid=bssid, client=args.client, count=args.count, burst=args.burst)
    print(f"Sent {sent} deauth packets.")


def cmd_handshake(args):
    """Capture WPA handshake."""
    bssid = require_target(args)
    require_confirm(args, "Handshake Capture (deauth may be used)")
    iface = get_wireless_iface(getattr(args, "iface", ""))

    print(f"Capturing handshake for {bssid} ch={args.channel} ...")

    from core.handshake import capture_handshake
    result = capture_handshake(
        iface, bssid=bssid, channel=args.channel,
        essid=getattr(args, "essid", ""),
        duration=args.duration, deauth_count=args.deauth_count
    )
    if result:
        outfile = args.output or f"handshake-{bssid.replace(':', '-')}.hc22000"
        with open(outfile, "w") as f:
            f.write(result + "\n")
        print(f"Handshake captured: {outfile}")
    else:
        print("No handshake captured. Try:")
        print("  - Ensure clients are connected to the target AP")
        print("  - Increase duration or deauth count")
        print("  - Check signal strength")


def cmd_pmkid(args):
    """Capture PMKID."""
    bssid = require_target(args)
    require_confirm(args, "PMKID Capture")
    iface = get_wireless_iface(getattr(args, "iface", ""))

    print(f"Capturing PMKID for {bssid} ...")

    from core.pmkid import capture_pmkid
    result = capture_pmkid(iface, bssid=bssid, channel=args.channel,
                          essid=getattr(args, "essid", ""),
                          duration=args.duration)
    if result:
        outfile = args.output or f"pmkid-{bssid.replace(':', '-')}.hc22000"
        with open(outfile, "w") as f:
            f.write(result + "\n")
        print(f"PMKID captured: {outfile}")
    else:
        print("No PMKID captured. Try:")
        print("  - Ensure target AP supports PMKID (most WPA2 APs do)")
        print("  - hcxdumptool provides more reliable PMKID capture")


def cmd_crack(args):
    """Crack captured hashes."""
    if not os.path.exists(args.file):
        print(f"Hash file not found: {args.file}")
        sys.exit(1)

    # Check resources
    from core.cracker import ResourceScheduler
    sched = ResourceScheduler.available()
    print(f"Resources: {sched['cpu_count']} CPUs, GPU: {sched['has_gpu']}")
    print(f"Recommended backend: {sched['recommended_backend']}")

    if args.force_cpu:
        backend = "cpu"
    elif args.hashcat:
        backend = "hashcat"
    else:
        backend = "auto"

    from core.cracker import Cracker
    cracker = Cracker(backend=backend)

    print(f"Cracking {args.file} ...")
    if args.wordlist:
        print(f"  Wordlist: {args.wordlist}")
    if args.rule:
        print(f"  Rules: {args.rule}")
    if args.mask:
        print(f"  Mask: {args.mask}")

    result = cracker.crack(
        args.file,
        wordlist=args.wordlist or "",
        rule_file=args.rule or "",
        mask=args.mask or "",
        timeout=args.timeout
    )

    if result.success:
        print(f"\n  PASSWORD FOUND: {result.password}")
    else:
        print(f"\n  Not found ({result.attempts} attempts, {result.duration_seconds:.0f}s)")
    if result.speed:
        print(f"  Speed: {result.speed}")


def cmd_wep(args):
    """Crack WEP network."""
    bssid = require_target(args)
    require_confirm(args, "WEP Cracking Attack")
    iface = get_wireless_iface(getattr(args, "iface", ""))

    print(f"Cracking WEP {bssid} ...")

    from core.wep import crack_wep
    result = crack_wep(iface, bssid=bssid, channel=args.channel, duration=args.duration)

    if result.get("key"):
        print(f"  WEP KEY: {result['key']}")
    else:
        print(f"  {result.get('error', 'Not cracked')}")
        print(f"  IVs collected: {result.get('ivs_collected', 0)}")


def cmd_wps(args):
    """WPS PIN attack."""
    bssid = require_target(args)
    require_confirm(args, "WPS PIN Brute Force")
    iface = get_wireless_iface(getattr(args, "iface", ""))

    print(f"WPS attack on {bssid} ...")

    from core.wps import crack_wps, brute_force_pins
    if args.pin:
        result = crack_wps(iface, bssid=bssid, channel=str(args.channel or ""),
                          pin=args.pin, timeout=args.timeout, pixie=args.pixie)
    else:
        result = brute_force_pins(iface, bssid=bssid,
                                 channel=str(args.channel or ""),
                                 vendor=getattr(args, "vendor", ""),
                                 max_attempts=args.max_attempts)

    if result.get("wps_pin"):
        print(f"  WPS PIN: {result['wps_pin']}")
    if result.get("wpa_psk"):
        print(f"  WPA PSK: {result['wpa_psk']}")
    if result.get("error"):
        print(f"  Error: {result['error']}")
    if not result.get("wps_pin") and not result.get("wpa_psk"):
        print("  WPS PIN not recovered.")


def cmd_attack(args):
    """High-level automatic attack: scan -> choose strategy -> capture -> crack."""
    bssid = require_target(args)
    require_confirm(args, "Automated Attack")
    iface = get_wireless_iface(getattr(args, "iface", ""))

    print(f"\n{'='*60}")
    print(f"  AUTOMATED ATTACK on {bssid}")
    print(f"  Strategy: {args.strategy}")
    print(f"{'='*60}\n")

    # Step 1: Scan to identify target
    from core.scanner import quick_scan
    print("[1/4] Scanning for target network...")
    nets = quick_scan(iface, duration=15)
    target = None
    for net in nets:
        if net["bssid"].lower() == bssid.lower():
            target = net
            break

    if not target:
        print(f"Target {bssid} not found in scan. Proceeding anyway...")
        target = {"bssid": bssid, "essid": getattr(args, "essid", ""),
                  "channel": getattr(args, "channel", 0),
                  "encryption": "WPA2"}

    enc = target.get("encryption", "WPA2")
    essid = target.get("essid", "") or getattr(args, "essid", "")
    channel = target.get("channel", 0) or getattr(args, "channel", 0)
    print(f"  Target: {essid} ({bssid}) — {enc} CH:{channel}")

    # Step 2: Choose attack vector
    hash_file = None

    if args.strategy == "auto":
        if enc == "OPEN":
            print("\n[!] Network is OPEN — no password required.")
            return
        elif enc == "WEP":
            args.strategy = "wep"
        elif enc in ("WPA", "WPA2"):
            args.strategy = "pmkid_then_handshake"
        else:
            args.strategy = "pmkid_then_handshake"

    # Step 3: Capture
    print(f"\n[2/4] Capturing via strategy: {args.strategy}")

    hash_lines = []

    if args.strategy in ("handshake", "pmkid_then_handshake"):
        from core.handshake import capture_handshake
        print("  Trying handshake capture...")
        hs = capture_handshake(iface, bssid=bssid, channel=channel,
                              essid=essid, duration=args.duration,
                              deauth_count=getattr(args, "deauth_count", 3))
        if hs:
            hash_file = f"/tmp/attack-{bssid.replace(':','-')}.hc22000"
            with open(hash_file, "w") as f:
                f.write(hs + "\n")
            print(f"  Handshake captured: {hash_file}")

    if args.strategy in ("pmkid", "pmkid_then_handshake") and not hash_file:
        from core.pmkid import capture_pmkid
        print("  Trying PMKID capture...")
        pmkid = capture_pmkid(iface, bssid=bssid, channel=channel,
                             essid=essid, duration=min(60, args.duration))
        if pmkid:
            hash_file = f"/tmp/attack-{bssid.replace(':','-')}.hc22000"
            with open(hash_file, "w") as f:
                f.write(pmkid + "\n")
            print(f"  PMKID captured: {hash_file}")

    if args.strategy == "wep":
        from core.wep import crack_wep
        print("  Running WEP attack...")
        result = crack_wep(iface, bssid=bssid, channel=channel,
                          duration=args.duration)
        if result.get("key"):
            print(f"\n[!] WEP KEY: {result['key']}")
            return
        else:
            print(f"  WEP cracking failed: {result.get('error', 'unknown')}")

    if not hash_file:
        print("\n[!] No hash captured. Target may have no clients and no PMKID support.")
        return

    # Step 4: Crack
    wordlist = getattr(args, "wordlist", "") or ""
    print(f"\n[3/4] Cracking {hash_file} ...")

    from core.cracker import Cracker, ResourceScheduler
    sched = ResourceScheduler.available()
    print(f"  Backend: {sched['recommended_backend']}")

    cracker = Cracker(backend="auto")
    result = cracker.crack(hash_file, wordlist=wordlist,
                          rule_file=getattr(args, "rule", "") or "",
                          mask=getattr(args, "mask", "") or "",
                          timeout=args.timeout)

    print(f"\n[4/4] Result:")
    if result.success:
        print(f"  PASSWORD: {result.password}")
    else:
        print(f"  Not cracked ({result.attempts} attempts in {result.duration_seconds:.0f}s)")
        print(f"  Try with a larger wordlist or mask attack.")


def cmd_info(args):
    """Show wireless interface capabilities."""
    iface = get_wireless_iface(getattr(args, "iface", ""))
    print_capability_report(iface)


def cmd_wps_scan(args):
    """Scan for WPS-enabled APs."""
    iface = get_wireless_iface(getattr(args, "iface", ""))
    print(f"Scanning for WPS APs on {iface} ...")
    from core.wps import scan_wps
    aps = scan_wps(iface, timeout=args.duration)
    if aps:
        for ap in aps:
            locked = " [LOCKED]" if ap.get("wps_locked") else ""
            print(f"  {ap['bssid']}  {ap.get('essid', '')}  CH:{ap.get('channel', '')}  "
                  f"SIG:{ap.get('signal', '')}{locked}")
    else:
        print("No WPS-enabled APs found.")


# -- Main CLI -----------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="WiFi Security Audit Tool — for authorized testing only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        Examples:
          %(prog)s scan                          Scan nearby networks
          %(prog)s info                          Show interface capabilities
          %(prog)s capture -c 6 -o out.pcap      Capture packets on channel 6
          %(prog)s deauth --bssid aa:bb:cc:dd:ee:ff --confirm --agree
          %(prog)s handshake --bssid aa:bb:cc:dd:ee:ff -c 6 --confirm --agree
          %(prog)s pmkid --bssid aa:bb:cc:dd:ee:ff --confirm --agree
          %(prog)s crack handshake.hc22000 -w rockyou.txt
          %(prog)s attack --bssid aa:bb:cc:dd:ee:ff --confirm --agree
        """)
    )

    parser.add_argument("--no-banner", action="store_true", help="Skip legal banner")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # scan
    p = sub.add_parser("scan", help="Scan for WiFi networks")
    p.add_argument("-i", "--iface", default="", help="Wireless interface")
    p.add_argument("-b", "--band", default="all", choices=["2.4", "5", "all"])
    p.add_argument("-d", "--duration", type=int, default=30)
    p.add_argument("-o", "--output", default="", help="Output prefix for CSV")
    p.add_argument("--live", action="store_true", help="Live-updating display")

    # info
    p = sub.add_parser("info", help="Show interface capabilities")
    p.add_argument("-i", "--iface", default="")

    # capture
    p = sub.add_parser("capture", help="Capture raw packets")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("-c", "--channel", type=int, default=0)
    p.add_argument("-d", "--duration", type=int, default=30)
    p.add_argument("-o", "--output", default="")

    # deauth
    p = sub.add_parser("deauth", help="Send deauth packets (DESTRUCTIVE)")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("--bssid", required=True)
    p.add_argument("--client", default="FF:FF:FF:FF:FF:FF")
    p.add_argument("--count", type=int, default=10)
    p.add_argument("--burst", type=int, default=1)
    p.add_argument("--confirm", action="store_true", help="Confirm destructive action")
    p.add_argument("--agree", action="store_true", help="Acknowledge legal notice")

    # handshake
    p = sub.add_parser("handshake", help="Capture WPA handshake (DESTRUCTIVE)")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("--bssid", required=True)
    p.add_argument("--essid", default="")
    p.add_argument("-c", "--channel", type=int, default=0)
    p.add_argument("-d", "--duration", type=int, default=120)
    p.add_argument("--deauth-count", type=int, default=3)
    p.add_argument("-o", "--output", default="")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--agree", action="store_true")

    # pmkid
    p = sub.add_parser("pmkid", help="Capture PMKID (DESTRUCTIVE)")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("--bssid", required=True)
    p.add_argument("--essid", default="")
    p.add_argument("-c", "--channel", type=int, default=0)
    p.add_argument("-d", "--duration", type=int, default=60)
    p.add_argument("-o", "--output", default="")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--agree", action="store_true")

    # crack
    p = sub.add_parser("crack", help="Crack captured hashes")
    p.add_argument("file", help="Hash file (.hc22000)")
    p.add_argument("-w", "--wordlist", default="")
    p.add_argument("-r", "--rule", default="")
    p.add_argument("--mask", default="")
    p.add_argument("-t", "--timeout", type=int, default=None)
    p.add_argument("--hashcat", action="store_true", help="Force hashcat backend")
    p.add_argument("--force-cpu", action="store_true", help="Force CPU backend")

    # wep
    p = sub.add_parser("wep", help="Crack WEP (DESTRUCTIVE)")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("--bssid", required=True)
    p.add_argument("-c", "--channel", type=int, default=0)
    p.add_argument("-d", "--duration", type=int, default=120)
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--agree", action="store_true")

    # wps
    p = sub.add_parser("wps", help="WPS PIN attack (DESTRUCTIVE)")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("--bssid", required=True)
    p.add_argument("-c", "--channel", type=int, default=0)
    p.add_argument("-t", "--timeout", type=int, default=300)
    p.add_argument("--pin", default="")
    p.add_argument("--pixie", action="store_true")
    p.add_argument("--vendor", default="")
    p.add_argument("--max-attempts", type=int, default=1000)
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--agree", action="store_true")

    # wps-scan
    p = sub.add_parser("wps-scan", help="Scan for WPS-enabled APs")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("-d", "--duration", type=int, default=30)

    # attack (high-level)
    p = sub.add_parser("attack", help="Automated attack (DESTRUCTIVE)")
    p.add_argument("-i", "--iface", default="")
    p.add_argument("--bssid", required=True)
    p.add_argument("--essid", default="")
    p.add_argument("-c", "--channel", type=int, default=0)
    p.add_argument("-d", "--duration", type=int, default=120)
    p.add_argument("--strategy", default="auto",
                   choices=["auto", "handshake", "pmkid", "pmkid_then_handshake", "wep"])
    p.add_argument("-w", "--wordlist", default="")
    p.add_argument("-r", "--rule", default="")
    p.add_argument("--mask", default="")
    p.add_argument("-t", "--timeout", type=int, default=None)
    p.add_argument("--deauth-count", type=int, default=3)
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--agree", action="store_true")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if not args.no_banner:
        print_banner()

    if args.command in DESTRUCTIVE_ACTIONS:
        require_confirm(args, args.command)

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "info":
        cmd_info(args)
    elif args.command == "capture":
        cmd_capture(args)
    elif args.command == "deauth":
        cmd_deauth(args)
    elif args.command == "handshake":
        cmd_handshake(args)
    elif args.command == "pmkid":
        cmd_pmkid(args)
    elif args.command == "crack":
        cmd_crack(args)
    elif args.command == "wep":
        cmd_wep(args)
    elif args.command == "wps":
        cmd_wps(args)
    elif args.command == "wps-scan":
        cmd_wps_scan(args)
    elif args.command == "attack":
        cmd_attack(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
