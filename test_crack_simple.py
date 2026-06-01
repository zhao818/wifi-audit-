"""Simple single-process crack test — no multiprocessing issues."""
import sys
sys.path.insert(0, r'C:\Users\zhaot\wifi-audit')

from utils.crypto import pbkdf2_sha1, compute_pmkid, format_pmkid_hash
import hashlib, hmac, time

# Create a test hash with known password
password = "admin123"
ssid = "CMCC-2502"
ap_mac = "c8:bf:4c:aa:ad:c0"
sta_mac = "0e:c5:85:a2:d9:ce"

pmk = pbkdf2_sha1(password, ssid)
pmkid = compute_pmkid(pmk, bytes.fromhex(ap_mac.replace(":", "")), bytes.fromhex(sta_mac.replace(":", "")))
hash_line = format_pmkid_hash(pmkid, ap_mac, sta_mac, ssid)

print(f"Target: {ssid} ({ap_mac})")
print(f"Hash: {hash_line[:80]}...")
print()

# Test cracking with wordlist
wordlist = [
    "12345678", "password", "admin", "qwerty", "letmein",
    "admin123", "password123", "welcome", "monkey", "changeme",
    "iloveyou", "1234567890", "abc123", "88888888", "00000000",
]

print(f"Testing {len(wordlist)} passwords...")
start = time.time()

for word in wordlist:
    pmk_test = hashlib.pbkdf2_hmac("sha1", word.encode(), ssid.encode(), 4096, 32)
    pmkid_test = hmac.new(pmk_test, b"PMK Name" + bytes.fromhex(ap_mac.replace(":", "")) + bytes.fromhex(sta_mac.replace(":", "")), "sha1").digest()[:16]
    if pmkid_test == pmkid:
        print(f"  FOUND: {word} ({time.time()-start:.2f}s)")
        break
else:
    print(f"  Not found in wordlist ({time.time()-start:.2f}s)")

# Benchmark
print()
print("Speed benchmark:")
t0 = time.time()
n = 100
for i in range(n):
    hashlib.pbkdf2_hmac("sha1", f"test{i}".encode(), ssid.encode(), 4096, 32)
elapsed = time.time() - t0
print(f"  {n} hashes in {elapsed:.2f}s = {n/elapsed:.0f} h/s (single core)")
print(f"  With 15 workers: ~{15*n/elapsed:.0f} h/s")
