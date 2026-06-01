import sys
sys.path.insert(0, r'C:\Users\zhaot\wifi-audit')

# Try different scapy API locations
try:
    from scapy.all import get_windows_if_list
    ifaces = get_windows_if_list()
    for i in ifaces:
        print(f"{i.get('name','')} | {i.get('description','')} | {i.get('guid','')}")
except ImportError:
    pass

# Alternative: use scapy's interfaces directly
try:
    from scapy.all import IFACES
    ifaces = IFACES.data
    for name, iface in ifaces.items():
        desc = getattr(iface, 'description', '') or getattr(iface, 'name', '')
        if any(x in str(desc) for x in ['Realtek', 'Wi-Fi', 'Wireless', '8812', 'Intel']):
            print(f"{name} | {desc}")
except Exception as e:
    print(f"IFACES error: {e}")

# Alternative 2: scapy.config
try:
    from scapy.config import conf
    from scapy.arch.windows import get_windows_if_list as gwif
    ifaces = gwif()
    for i in ifaces:
        desc = i.get('description', '')
        if any(x in desc for x in ['Realtek', 'Wi-Fi', 'Wireless', '8812']):
            print(f"{i['name']} | {desc} | {i['guid']}")
except Exception as e:
    print(f"alt2 error: {e}")
