"""SQLite storage. One connection guarded by a lock (the workload is small and write-light)."""

import json
import sqlite3
import threading
import time

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  ts REAL NOT NULL,
  ip TEXT, method TEXT, host TEXT, uri TEXT, ua TEXT,
  headers TEXT, body TEXT,
  status INTEGER,
  verdict TEXT,              -- blocked | allowed | pending
  blocked_by TEXT,           -- crs | ml | crs+ml | custom | blocklist | ''
  crs_score INTEGER DEFAULT 0,
  rules TEXT DEFAULT '[]',   -- JSON list of matched rules
  ml_score REAL, ml_class TEXT, ml_version TEXT,
  ml_body_score REAL, ml_body_class TEXT,
  category TEXT, severity TEXT,
  label TEXT, label_category TEXT, label_by TEXT, label_ts REAL,
  source TEXT DEFAULT 'edge'
);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip);

CREATE TABLE IF NOT EXISTS models (
  version TEXT PRIMARY KEY,
  created REAL, status TEXT,   -- active | candidate | rejected | retired
  path TEXT, metrics TEXT, info TEXT, decided_by TEXT, decided_ts REAL, note TEXT
);

CREATE TABLE IF NOT EXISTS suggestions (
  id TEXT PRIMARY KEY, created REAL, kind TEXT,   -- rule | exclusion
  status TEXT,                                    -- pending | approved | rejected | deployed
  title TEXT, rationale TEXT, rule TEXT, evidence TEXT, backtest TEXT,
  decided_by TEXT, decided_ts REAL
);

CREATE TABLE IF NOT EXISTS custom_rules (
  id INTEGER PRIMARY KEY, created REAL, kind TEXT, -- rule | exclusion
  title TEXT, rule TEXT, enabled INTEGER DEFAULT 1, source TEXT
);

CREATE TABLE IF NOT EXISTS iplists (
  ip TEXT PRIMARY KEY, list TEXT, reason TEXT, created REAL, expires REAL
);

CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, target TEXT, detail TEXT
);

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, created REAL, updated REAL, title TEXT,
  status TEXT,          -- new | investigating | contained | resolved
  severity TEXT, assignee TEXT, source TEXT, source_ref TEXT
);
CREATE TABLE IF NOT EXISTS incident_events (incident_id TEXT, event_id TEXT, PRIMARY KEY (incident_id, event_id));
CREATE TABLE IF NOT EXISTS incident_timeline (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT, ts REAL, actor TEXT, kind TEXT, text TEXT
);
"""

_lock = threading.RLock()
_conn = None


def conn():
    global _conn
    if _conn is None:
        config.ensure_dirs()
        _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, isolation_level=None)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.executescript(SCHEMA)
    return _conn


def q(sql, args=()):
    with _lock:
        return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def x(sql, args=()):
    with _lock:
        return conn().execute(sql, args)


def many(sql, rows):
    with _lock:
        c = conn()
        c.execute("BEGIN")
        try:
            c.executemany(sql, rows)
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise


# -- settings -----------------------------------------------------------------

def settings():
    out = dict(config.DEFAULT_SETTINGS)
    for r in q("SELECT k, v FROM settings"):
        try:
            out[r["k"]] = json.loads(r["v"])
        except ValueError:
            pass
    return out


def set_settings(values):
    for k, v in values.items():
        x("INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))


def meta_get(k, default=None):
    r = one("SELECT v FROM meta WHERE k=?", (k,))
    return json.loads(r["v"]) if r else default


def meta_set(k, v):
    x("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))


def audit(actor, action, target="", detail=""):
    x("INSERT INTO audit(ts, actor, action, target, detail) VALUES(?,?,?,?,?)",
      (time.time(), actor, action, target, detail if isinstance(detail, str) else json.dumps(detail)))
