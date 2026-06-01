"""
Tests for password cracking.
"""
import unittest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.cracker import (
    ResourceScheduler, Cracker, CrackResult,
    _parse_hash_file, _load_wordlist,
    generate_mask_candidates, apply_rules,
    load_best64_rules
)


class TestResourceScheduler(unittest.TestCase):
    def test_available(self):
        sched = ResourceScheduler.available()
        self.assertIn("cpu_count", sched)
        self.assertIn("has_gpu", sched)
        self.assertIn("recommended_backend", sched)
        self.assertGreater(sched["cpu_count"], 0)
        self.assertGreaterEqual(sched["worker_count"], 1)


class TestParseHashFile(unittest.TestCase):
    def test_empty_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".hc22000", delete=False) as f:
            f.write("")
            path = f.name
        try:
            hashes = _parse_hash_file(path)
            self.assertEqual(hashes, [])
        finally:
            os.unlink(path)

    def test_valid_hash(self):
        import tempfile
        line = "WPA*02*abcd1234*001122334455*001122334466*TestSSID*41414141*42424242*ZGF0YQ=="
        with tempfile.NamedTemporaryFile(mode="w", suffix=".hc22000", delete=False) as f:
            f.write(line + "\n")
            path = f.name
        try:
            hashes = _parse_hash_file(path)
            self.assertEqual(len(hashes), 1)
            self.assertEqual(hashes[0]["essid"], "TestSSID")
            self.assertEqual(hashes[0]["ap_mac"], "001122334455")
            self.assertEqual(hashes[0]["sta_mac"], "001122334466")
        finally:
            os.unlink(path)


class TestMaskGeneration(unittest.TestCase):
    def test_digit_mask(self):
        candidates = generate_mask_candidates("?d?d?d", limit=100)
        self.assertEqual(len(candidates), 100)  # First 100 of 1000
        self.assertTrue(all(c.isdigit() for c in candidates))

    def test_mixed_mask(self):
        candidates = generate_mask_candidates("a?d", limit=200)
        self.assertIn("a0", candidates)
        self.assertIn("a9", candidates)

    def test_literal_only(self):
        candidates = generate_mask_candidates("abc", limit=10)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0], "abc")


class TestRuleEngine(unittest.TestCase):
    def test_uppercase(self):
        results = apply_rules("test", ["u"])
        self.assertIn("TEST", results)

    def test_lowercase(self):
        results = apply_rules("TEST", ["l"])
        self.assertIn("test", results)

    def test_capitalize(self):
        results = apply_rules("test", ["c"])
        self.assertIn("Test", results)

    def test_reverse(self):
        results = apply_rules("abc", ["r"])
        self.assertIn("cba", results)

    def test_append(self):
        results = apply_rules("test", ["$1"])
        self.assertIn("test1", results)

    def test_prepend(self):
        results = apply_rules("test", ["^1"])
        self.assertIn("1test", results)

    def test_duplicate(self):
        results = apply_rules("ab", ["d"])
        self.assertIn("abab", results)

    def test_nop(self):
        results = apply_rules("test", [":"])
        self.assertIn("test", results)

    def test_best64_loads(self):
        rules = load_best64_rules()
        self.assertGreater(len(rules), 10)
        self.assertIn(":", rules)
        self.assertIn("u", rules)
        self.assertIn("$1", rules)


class TestCrackResult(unittest.TestCase):
    def test_defaults(self):
        r = CrackResult()
        self.assertFalse(r.success)
        self.assertEqual(r.password, "")

    def test_success(self):
        r = CrackResult(password="test123", success=True)
        self.assertTrue(r.success)
        self.assertEqual(r.password, "test123")


if __name__ == "__main__":
    unittest.main()
