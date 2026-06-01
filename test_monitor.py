"""Test monitor mode scan on Realtek 8812BU."""
import sys
sys.path.insert(0, r'C:\Users\zhaot\wifi-audit')

from scapy.all import sniff, Dot11, Dot11Beacon
import time

# Realtek 8812BU Npcap interface
IFACE = r'\Device\NPF_{C6B2EC60-72EC-474E-831A-534479778AA8}'

print(f"Testing monitor mode on {IFACE}")
print("Scanning for 15 seconds...")

nets = {}

def handle_pkt(pkt):
    try:
        if pkt.haslayer(Dot11Beacon):
            dot11 = pkt[Dot11]
            bssid = (dot11.addr3 or "").lower()
            if not bssid or bssid in nets:
                return
            essid = pkt[Dot11Beacon].info.decode("utf-8", errors="replace") if pkt[Dot11Beacon].info else ""
            nets[bssid] = essid
            print(f"  {bssid}  {essid}")
    except:
        pass

try:
    sniff(iface=IFACE, prn=handle_pkt, timeout=15, monitor=True, store=False)
    print(f"\nFound {len(nets)} networks via monitor mode!")
except Exception as e:
    print(f"Error: {e}")
    print("\nMonitor mode may not work on this adapter.")
    print("Try installing WlanHelper from Npcap and running:")
    print(r'  "C:\Program Files\Npcap\WlanHelper.exe" \Device\NPF_{C6B2EC60-72EC-474E-831A-534479778AA8} mode monitor')
