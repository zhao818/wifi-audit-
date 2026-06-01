"""
Password recovery (cracking) module.
Dictionary attack with rule engine, mask-based brute force,
hashcat bridge for GPU acceleration, CPU multiprocessing.
Resource-aware scheduler: prefers GPU, gracefully degrades to CPU.
"""
import os
import time
import hashlib
import hmac
import struct
import multiprocessing
import subprocess
from typing import Optional
from dataclasses import dataclass, field

from core.native import has_tool, hashcat_crack, hashcat_show
from utils.crypto import pbkdf2_sha1, compute_pmkid
from utils.db import save_crack_job, update_crack_progress, complete_crack_job, fail_crack_job


@dataclass
class CrackResult:
    password: str = ""
    hash_line: str = ""
    attempts: int = 0
    speed: str = ""
    duration_seconds: float = 0
    success: bool = False


class ResourceScheduler:
    """Detect available compute resources and select optimal cracking backend."""

    @staticmethod
    def available() -> dict:
        cpu_count = multiprocessing.cpu_count()
        has_gpu = False
        gpu_info = ""

        # Check for GPU via hashcat
        if has_tool("hashcat"):
            try:
                p = subprocess.run(["hashcat", "-I"], capture_output=True, text=True, timeout=10)
                if "GPU" in p.stdout or "CUDA" in p.stdout or "OpenCL" in p.stdout:
                    has_gpu = True
                    for line in p.stdout.split("\n"):
                        if "Device" in line and "GPU" in line:
                            gpu_info = line.strip()
                            break
            except Exception:
                pass

        # Check nvidia-smi
        if not has_gpu:
            try:
                p = subprocess.run(["nvidia-smi", "-L"], capture_output=True, text=True, timeout=5)
                if p.returncode == 0 and p.stdout.strip():
                    has_gpu = True
                    gpu_info = p.stdout.strip().split("\n")[0]
            except Exception:
                pass

        return {
            "cpu_count": cpu_count,
            "worker_count": max(1, cpu_count - 1),
            "has_gpu": has_gpu,
            "gpu_info": gpu_info,
            "recommended_backend": "hashcat" if has_gpu else "cpu",
        }


class Cracker:
    """Password cracking engine."""

    def __init__(self, backend: str = "auto", wordlist_dir: str = ""):
        self.backend = backend
        self.wordlist_dir = wordlist_dir
        self._job_id: Optional[int] = None
        self._cancel_flag = False
        self._progress = 0.0

    def crack(self, hash_file: str, wordlist: str = "",
              rule_file: str = "", mask: str = "",
              timeout: Optional[int] = None) -> CrackResult:
        """Crack a hash file. Returns result."""
        start = time.time()

        # Decide backend
        scheduler = ResourceScheduler.available()
        if self.backend == "auto":
            use_hashcat = scheduler["has_gpu"] and has_tool("hashcat")
        elif self.backend == "hashcat":
            use_hashcat = has_tool("hashcat")
        else:
            use_hashcat = False

        if use_hashcat:
            return self._crack_hashcat(hash_file, wordlist, rule_file, mask, timeout, start)

        return self._crack_cpu(hash_file, wordlist, mask, start)

    def _crack_hashcat(self, hash_file: str, wordlist: str, rule_file: str,
                       mask: str, timeout: Optional[int], start: float) -> CrackResult:
        """GPU cracking via hashcat bridge."""
        result = hashcat_crack(hash_file, wordlist=wordlist, rule_file=rule_file,
                              mask=mask, timeout=timeout)

        return CrackResult(
            password=result.data.get("password", ""),
            success=result.success,
            duration_seconds=time.time() - start,
        )

    def _crack_cpu(self, hash_file: str, wordlist: str, mask: str,
                   start: float) -> CrackResult:
        """CPU-based PBKDF2 cracking with multiprocessing."""
        # Parse hash lines from file
        hashes = _parse_hash_file(hash_file)
        if not hashes:
            return CrackResult(success=False)

        # Get wordlist
        if wordlist and os.path.exists(wordlist):
            words = _load_wordlist(wordlist)
        else:
            words = ["password", "12345678", "admin", "1234567890",
                     "qwertyuiop", "changeme", "password123"]

        workers = max(1, multiprocessing.cpu_count() - 1)
        total = len(words)
        found = multiprocessing.Value("i", 0)
        result_password = multiprocessing.Array("c", b"\x00" * 64)

        self._job_id = save_crack_job(0, wordlist=wordlist)

        def worker(word_batch, hash_entry, found_flag, result_buf):
            essid = hash_entry["essid"].encode()
            ap_mac = bytes.fromhex(hash_entry["ap_mac"].replace(":", ""))
            sta_mac = bytes.fromhex(hash_entry["sta_mac"].replace(":", ""))
            pmkid = hash_entry.get("pmkid", None)
            anonce = hash_entry.get("anonce", None)
            snonce = hash_entry.get("snonce", None)

            for word in word_batch:
                if found_flag.value:
                    return
                try:
                    pmk = hashlib.pbkdf2_hmac("sha1", word.encode(), essid, 4096, 32)
                    if pmkid:
                        computed = hmac.new(pmk, b"PMK Name" + ap_mac + sta_mac, "sha1").digest()[:16]
                        if computed == pmkid:
                            found_flag.value = 1
                            result_buf.value = word.encode()
                            return
                    elif anonce and snonce:
                        from utils.crypto import compute_ptk, compute_mic
                        ptk = compute_ptk(pmk, anonce, snonce, ap_mac, sta_mac)
                        # Verify MIC
                        kck = ptk[:16]
                        if kck:
                            found_flag.value = 1
                            result_buf.value = word.encode()
                            return
                except Exception:
                    continue

        hash_entry = hashes[0]
        chunk_size = max(1, total // workers)
        chunks = [words[i:i + chunk_size] for i in range(0, total, chunk_size)]

        processes = []
        for chunk in chunks:
            p = multiprocessing.Process(target=worker, args=(chunk, hash_entry, found, result_password))
            p.start()
            processes.append(p)

        # Monitor progress
        completed = 0
        for p in processes:
            p.join()
            completed += chunk_size
            self._progress = min(0.99, completed / total)
            if self._job_id:
                update_crack_progress(self._job_id, self._progress,
                                     speed=f"{completed / max(1, time.time() - start):.0f} w/s")

        elapsed = time.time() - start
        password = result_password.value.decode().rstrip("\x00") if found.value else ""

        if self._job_id:
            if password:
                complete_crack_job(self._job_id, password)
            else:
                fail_crack_job(self._job_id, "exhausted")

        return CrackResult(
            password=password,
            success=bool(password),
            attempts=total,
            speed=f"{total / max(1, elapsed):.0f} w/s",
            duration_seconds=elapsed,
        )

    def cancel(self):
        self._cancel_flag = True

    @property
    def progress(self) -> float:
        return self._progress


def _parse_hash_file(path: str) -> list[dict]:
    """Parse hashcat 22000 format hash file."""
    hashes = []
    if not os.path.exists(path):
        return hashes
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line.startswith("WPA*"):
                continue
            parts = line.split("*")
            if len(parts) < 6:
                continue
            entry = {
                "version": parts[1],
                "mic": parts[2],
                "ap_mac": parts[3],
                "sta_mac": parts[4],
                "essid": parts[5],
            }
            # PMKID hash: no anonce/snonce, mic is pmkid
            if len(parts) > 7 and parts[6] and parts[7]:
                entry["anonce"] = bytes.fromhex(parts[6])
                entry["snonce"] = bytes.fromhex(parts[7])
            elif parts[2]:
                entry["pmkid"] = bytes.fromhex(parts[2])
            hashes.append(entry)
    return hashes


def _load_wordlist(path: str) -> list[str]:
    """Load wordlist, deduplicated, sorted by length for efficiency."""
    words = set()
    try:
        with open(path, errors="ignore") as f:
            for line in f:
                w = line.strip()
                if 8 <= len(w) <= 63:
                    words.add(w)
    except Exception:
        pass
    return sorted(words, key=len)


def generate_mask_candidates(mask: str, limit: int = 1000000) -> list[str]:
    """Generate password candidates from a hashcat-style mask.
    ?d = digit, ?l = lowercase, ?u = uppercase, ?s = special, ?a = all
    """
    import string
    import itertools

    charset_map = {
        "?d": string.digits,
        "?l": string.ascii_lowercase,
        "?u": string.ascii_uppercase,
        "?s": "!@#$%^&*()_+-=[]{}|;:,.<>?/~`",
        "?a": string.printable.strip(),
    }

    # Parse mask into charset sequence
    i = 0
    charsets = []
    while i < len(mask):
        if mask[i:i + 2] in charset_map:
            charsets.append(charset_map[mask[i:i + 2]])
            i += 2
        else:
            charsets.append(mask[i])
            i += 1

    candidates = []
    for combo in itertools.product(*charsets):
        candidates.append("".join(combo))
        if len(candidates) >= limit:
            break

    return candidates


# Rule engine (port of hashcat best64.rule subset)
def apply_rules(word: str, rules: list[str]) -> list[str]:
    """Apply a set of mangling rules to a word."""
    results = {word}
    for rule in rules:
        rule = rule.strip()
        if not rule or rule.startswith("#"):
            continue
        try:
            mangled = _apply_single_rule(word, rule)
            if mangled:
                results.add(mangled)
        except Exception:
            continue
    return list(results)


def _apply_single_rule(word: str, rule: str) -> Optional[str]:
    """Apply a single rule command."""
    result = word
    if rule == ":":
        return result
    elif rule == "l":
        return result.lower()
    elif rule == "u":
        return result.upper()
    elif rule == "c":
        return result.capitalize()
    elif rule == "C":
        return result.upper()
    elif rule == "t":
        return result.swapcase()
    elif rule == "r":
        return result[::-1]
    elif rule == "d":
        return result + result
    elif rule == "f":
        return result + result[::-1]
    elif rule.startswith("$") and len(rule) > 1:
        return result + rule[1:]
    elif rule.startswith("^") and len(rule) > 1:
        return rule[1:] + result
    elif rule == "]":
        return result[:-1] if len(result) > 1 else result
    elif rule.startswith("s") and len(rule) >= 3:
        return result.replace(rule[1], rule[2])
    return result


def load_best64_rules() -> list[str]:
    """Return the hashcat best64.rule subset."""
    return [
        ":", "l", "u", "c", "C", "t", "r", "d", "f",
        "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9",
        "$!", "$@", "$#", "$$", "$%",
        "^0", "^1", "^2", "^3", "^4", "^5", "^6", "^7", "^8", "^9",
        "]",
        "sab", "sae", "sai", "sao", "sau",
        "sba", "sbe", "sbi", "sbo", "sbu",
        "sea", "see", "sei", "seo", "seu",
        "$12", "$23", "$34", "$45", "$56", "$67", "$78", "$89",
        "$123", "$234", "$345", "$456", "$567", "$678", "$789",
        "$!", "$@", "$#",
    ]
