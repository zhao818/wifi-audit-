"""
SQLite session persistence.
Stores metadata only: scan results, handshake summaries, crack task state.
Hot data (live scan frames) stays in memory; snapshots written on checkpoint.
"""
import sqlite3
import json
import time
import os
from typing import Optional


DB_PATH = os.path.expanduser("~/.wifi-audit/sessions.db")


def get_db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    _init_tables(conn)
    return conn


def _init_tables(conn: sqlite3.Connection):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            created_at REAL,
            updated_at REAL,
            status TEXT DEFAULT 'active'
        );
        CREATE TABLE IF NOT EXISTS networks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            bssid TEXT NOT NULL,
            essid TEXT,
            channel INTEGER,
            signal INTEGER,
            encryption TEXT,
            vendor TEXT,
            first_seen REAL,
            last_seen REAL,
            has_handshake INTEGER DEFAULT 0,
            has_pmkid INTEGER DEFAULT 0,
            note TEXT
        );
        CREATE TABLE IF NOT EXISTS handshakes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network_id INTEGER,
            hash_line TEXT NOT NULL,
            format TEXT DEFAULT 'hccapx',
            captured_at REAL,
            pcap_path TEXT,
            verified INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS crack_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            handshake_id INTEGER,
            wordlist TEXT,
            rule_file TEXT,
            mask TEXT,
            status TEXT DEFAULT 'pending',
            progress REAL DEFAULT 0.0,
            speed TEXT,
            eta TEXT,
            result TEXT,
            started_at REAL,
            updated_at REAL,
            pid INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_networks_session ON networks(session_id);
        CREATE INDEX IF NOT EXISTS idx_handshakes_network ON handshakes(network_id);
        CREATE INDEX IF NOT EXISTS idx_crack_jobs_handshake ON crack_jobs(handshake_id);
    """)
    conn.commit()


def create_session(name: str = "") -> int:
    conn = get_db()
    now = time.time()
    cur = conn.execute(
        "INSERT INTO sessions (name, created_at, updated_at) VALUES (?, ?, ?)",
        (name or f"session_{int(now)}", now, now)
    )
    conn.commit()
    conn.close()
    return cur.lastrowid


def save_network(session_id: int, bssid: str, essid: str = "",
                 channel: int = 0, signal: int = 0, encryption: str = "",
                 vendor: str = ""):
    conn = get_db()
    now = time.time()
    existing = conn.execute(
        "SELECT id FROM networks WHERE session_id=? AND bssid=?",
        (session_id, bssid)
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE networks SET essid=?, channel=?, signal=?, encryption=?, vendor=?, last_seen=? WHERE id=?",
            (essid, channel, signal, encryption, vendor, now, existing["id"])
        )
    else:
        conn.execute(
            "INSERT INTO networks (session_id, bssid, essid, channel, signal, encryption, vendor, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
            (session_id, bssid, essid, channel, signal, encryption, vendor, now, now)
        )
    conn.commit()
    conn.close()


def save_handshake(network_id: int, hash_line: str, format: str = "hccapx",
                   pcap_path: str = "", verified: bool = False) -> int:
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO handshakes (network_id, hash_line, format, captured_at, pcap_path, verified) VALUES (?,?,?,?,?,?)",
        (network_id, hash_line, format, time.time(), pcap_path, int(verified))
    )
    conn.execute("UPDATE networks SET has_handshake=1 WHERE id=?", (network_id,))
    conn.commit()
    hid = cur.lastrowid
    conn.close()
    return hid


def save_crack_job(handshake_id: int, wordlist: str = "", rule_file: str = "",
                   mask: str = "") -> int:
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO crack_jobs (handshake_id, wordlist, rule_file, mask, status, started_at, updated_at) VALUES (?,?,?,?,?,?,?)",
        (handshake_id, wordlist, rule_file, mask, "running", time.time(), time.time())
    )
    conn.commit()
    jid = cur.lastrowid
    conn.close()
    return jid


def update_crack_progress(job_id: int, progress: float, speed: str = "", eta: str = ""):
    conn = get_db()
    conn.execute(
        "UPDATE crack_jobs SET progress=?, speed=?, eta=?, updated_at=? WHERE id=?",
        (progress, speed, eta, time.time(), job_id)
    )
    conn.commit()
    conn.close()


def complete_crack_job(job_id: int, result: str = ""):
    conn = get_db()
    conn.execute(
        "UPDATE crack_jobs SET status='completed', result=?, updated_at=? WHERE id=?",
        (result, time.time(), job_id)
    )
    conn.commit()
    conn.close()


def fail_crack_job(job_id: int, error: str = ""):
    conn = get_db()
    conn.execute(
        "UPDATE crack_jobs SET status='failed', result=?, updated_at=? WHERE id=?",
        (error, time.time(), job_id)
    )
    conn.commit()
    conn.close()


def get_session_networks(session_id: int) -> list[dict]:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM networks WHERE session_id=? ORDER BY signal DESC",
        (session_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_handshakes(session_id: int = None, network_id: int = None) -> list[dict]:
    conn = get_db()
    if network_id:
        rows = conn.execute("SELECT * FROM handshakes WHERE network_id=?", (network_id,)).fetchall()
    elif session_id:
        rows = conn.execute(
            "SELECT h.* FROM handshakes h JOIN networks n ON h.network_id=n.id WHERE n.session_id=?",
            (session_id,)
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM handshakes").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_active_crack_jobs() -> list[dict]:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM crack_jobs WHERE status='running'"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
