"""Full cracking pipeline test."""
import sys
sys.path.insert(0, r'C:\Users\zhaot\wifi-audit')

from utils.crypto import pbkdf2_sha1, compute_pmkid, format_pmkid_hash
from core.cracker import Cracker, ResourceScheduler, apply_rules, load_best64_rules
import hashlib, hmac, time, os

print("=" * 50)
print("  WiFi Audit Tool - Crack Engine Test")
print("=" * 50)

# 1. Resource check
print("\n[1] Resource Scheduler")
sched = ResourceScheduler.available()
print(f"  CPUs: {sched['cpu_count']}")
print(f"  Workers: {sched['worker_count']}")
print(f"  Recommended: {sched['recommended_backend']}")

# 2. Generate test hashes
print("\n[2] Generating test hashes...")

# Test case 1: "admin123" / "MyWiFi"
password1, ssid1 = "admin123", "MyWiFi"
pmk1 = pbkdf2_sha1(password1, ssid1)
pmkid1 = compute_pmkid(pmk1, bytes.fromhex("aabbccddeeff"), bytes.fromhex("001122334455"))
h1 = format_pmkid_hash(pmkid1, "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", ssid1)

# Test case 2: "password123" / "TP-LINK_5G"
password2, ssid2 = "password123", "TP-LINK_5G"
pmk2 = pbkdf2_sha1(password2, ssid2)
pmkid2 = compute_pmkid(pmk2, bytes.fromhex("112233445566"), bytes.fromhex("010203040506"))
h2 = format_pmkid_hash(pmkid2, "11:22:33:44:55:66", "01:02:03:04:05:06", ssid2)

# Test case 3: "qwerty123" / "HomeNet"
password3, ssid3 = "qwerty123", "HomeNet"
pmk3 = pbkdf2_sha1(password3, ssid3)
pmkid3 = compute_pmkid(pmk3, bytes.fromhex("a1b2c3d4e5f6"), bytes.fromhex("102030405060"))
h3 = format_pmkid_hash(pmkid3, "a1:b2:c3:d4:e5:f6", "10:20:30:40:50:60", ssid3)

# Write hash file
hash_file = r"C:\Users\zhaot\wifi-audit\test_hashes.hc22000"
with open(hash_file, "w") as f:
    f.write(h1 + "\n" + h2 + "\n" + h3 + "\n")
print(f"  Created 3 hashes in {hash_file}")

# Write wordlist (100 common passwords)
common_pws = [
    "admin", "12345678", "password", "admin123", "1234567890", "qwerty",
    "password123", "qwerty123", "letmein", "welcome", "monkey", "dragon",
    "master", "football", "baseball", "iloveyou", "trustno1", "sunshine",
    "princess", "123456789", "11111111", "00000000", "abc123", "123123",
    "wifi1234", "changeme", "internet", "password1", "1234567", "iloveu",
]
wordlist_file = r"C:\Users\zhaot\wifi-audit\test_wordlist.txt"
with open(wordlist_file, "w") as f:
    for w in common_pws:
        f.write(w + "\n")
print(f"  Created wordlist: {len(common_pws)} words")

# 3. CPU Cracking
print("\n[3] CPU Multi-process Cracking...")
cracker = Cracker(backend="cpu")
start = time.time()
result = cracker.crack(hash_file, wordlist=wordlist_file)
elapsed = time.time() - start

print(f"  Success: {result.success}")
print(f"  Found: [{result.password}]" if result.password else "  Found: (none)")
print(f"  Attempts: {result.attempts}")
print(f"  Speed: {result.speed}")
print(f"  Time: {elapsed:.2f}s")

# 4. Verify found passwords
print("\n[4] Verification")
for pw, ssid in [(password1, ssid1), (password2, ssid2), (password3, ssid3)]:
    pmk = pbkdf2_sha1(pw, ssid)
    print(f"  {ssid}: password='{pw}' PMK={pmk.hex()[:16]}...")

# 5. Rule Engine
print("\n[5] Rule Engine (best64 subset)")
rules = load_best64_rules()
print(f"  Loaded {len(rules)} rules")
variants = apply_rules("password", rules[:10])
print(f"  'password' -> {len(variants)} variants: {variants[:7]}")

# 6. Speed benchmark
print("\n[6] Speed Benchmark")
test_pmk = pbkdf2_sha1("benchmark", "test")
t0 = time.time()
for i in range(50):
    pbkdf2_sha1(f"bench{i}", "test")
t1 = time.time()
print(f"  50 PBKDF2 iterations: {t1-t0:.2f}s ({(50/(t1-t0)):.0f} w/s)")

print("\n" + "=" * 50)
print("  All tests complete!")
print("=" * 50)
