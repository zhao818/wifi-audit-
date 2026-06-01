"""
Tests for SQLite persistence layer.
"""
import unittest
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from utils.db import (
    create_session, save_network, save_handshake,
    save_crack_job, update_crack_progress,
    complete_crack_job, fail_crack_job,
    get_session_networks, get_handshakes, get_active_crack_jobs
)


class TestSession(unittest.TestCase):
    def test_create_session(self):
        sid = create_session("test_session")
        self.assertGreater(sid, 0)

    def test_save_network(self):
        sid = create_session("test_net_session")
        save_network(sid, "00:11:22:33:44:55", essid="TestNet",
                     channel=6, signal=-45, encryption="WPA2")
        nets = get_session_networks(sid)
        self.assertGreaterEqual(len(nets), 1)
        self.assertTrue(any(n["essid"] == "TestNet" for n in nets))

    def test_network_upsert(self):
        sid = create_session("test_upsert_session")
        save_network(sid, "aa:bb:cc:dd:ee:ff", essid="First")
        save_network(sid, "aa:bb:cc:dd:ee:ff", essid="Updated")
        nets = get_session_networks(sid)
        matching = [n for n in nets if n["bssid"] == "aa:bb:cc:dd:ee:ff"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["essid"], "Updated")

    def test_handshake(self):
        sid = create_session("test_hs_session")
        save_network(sid, "11:22:33:44:55:66", essid="HSNet", encryption="WPA2")
        nets = get_session_networks(sid)
        self.assertGreaterEqual(len(nets), 1)
        net_id = nets[0]["id"]
        hid = save_handshake(net_id, "WPA*02*test*11:22:33:44:55:66*...")
        self.assertGreater(hid, 0)

    def test_crack_job(self):
        sid = create_session("test_crack_session")
        save_network(sid, "22:33:44:55:66:77", essid="CrackNet")
        nets = get_session_networks(sid)
        net_id = nets[0]["id"]
        hid = save_handshake(net_id, "WPA*02*hash*22:33:44:55:66:77*...")
        jid = save_crack_job(hid, wordlist="test.txt")
        self.assertGreater(jid, 0)

        update_crack_progress(jid, 0.5, "1000 w/s", "60s")
        complete_crack_job(jid, "password123")

    def test_get_active_jobs(self):
        jobs = get_active_crack_jobs()
        self.assertIsInstance(jobs, list)


if __name__ == "__main__":
    unittest.main()
