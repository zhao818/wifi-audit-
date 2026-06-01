"""
Tests for native tool bridge (tool availability checks).
"""
import unittest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.native import has_tool, available_tools


class TestToolDetection(unittest.TestCase):
    def test_has_tool_python(self):
        self.assertTrue(has_tool("python3") or has_tool("python"))

    def test_has_tool_nonexistent(self):
        self.assertFalse(has_tool("nonexistent_tool_xyz123"))

    def test_available_tools_dict(self):
        tools = available_tools()
        self.assertIsInstance(tools, dict)
        self.assertIn("aircrack-ng", tools)
        self.assertIn("hashcat", tools)
        self.assertIn("hcxdumptool", tools)
        self.assertIn("reaver", tools)


if __name__ == "__main__":
    unittest.main()
