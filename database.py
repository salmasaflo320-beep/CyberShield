"""طبقة قاعدة البيانات (SQLite)."""
import sqlite3
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
QUARANTINE = DATA / "quarantine"
DB_PATH = DATA / "cybershield.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user', active INTEGER NOT NULL DEFAULT 1, created TEXT);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, user_id INTEGER, filename TEXT, stored TEXT, size INTEGER,
  sha256 TEXT, md5 TEXT, filetype TEXT, entropy REAL, score INTEGER, level TEXT,
  findings TEXT, status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, user_id INTEGER, scan_id INTEGER, message TEXT,
  level TEXT, seen INTEGER DEFAULT 0, created TEXT);
CREATE TABLE IF NOT EXISTS activity(
  id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT, message TEXT, ip TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS rules(
  id INTEGER PRIMARY KEY, kind TEXT, value TEXT, created TEXT, UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""

DEFAULTS = {"max_mb": "20", "auto_quarantine": "1", "entropy_limit": "7.2",
            "alert_score": "40", "allow_register": "1"}


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def init():
    QUARANTINE.mkdir(parents=True, exist_ok=True)
    con = connect()
    with con:
        con.executescript(SCHEMA)
        for k, v in DEFAULTS.items():
            con.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
    con.close()
