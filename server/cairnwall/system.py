"""Real health checks for every component of the deployment."""

import os
import platform
import shutil
import socket
import subprocess
import threading
import time

from . import __version__, config, db, engine, learning

STARTED = time.time()
_caddy_version = None


def _caddy_ver():
    global _caddy_version
    if _caddy_version is None:
        exe = os.environ.get("CAIRNWALL_CADDY")
        try:
            out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=5).stdout.strip() if exe else ""
            _caddy_version = out.split()[0] if out else "unknown"
        except Exception:
            _caddy_version = "unknown"
    return _caddy_version


def _tcp(hostport, timeout=2.0):
    host, _, port = hostport.rpartition(":")
    t = time.time()
    try:
        with socket.create_connection((host or "127.0.0.1", int(port)), timeout=timeout):
            return True, round((time.time() - t) * 1000, 1)
    except (OSError, ValueError):
        return False, None


def _size(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def health():
    now = time.time()
    s = db.settings()
    eng = engine.status()
    prod = eng.get("producer") or {}
    comps = []

    def add(name, status, detail, metrics=None):
        comps.append({"name": name, "status": status, "detail": detail, "metrics": metrics or {}})

    caddy = eng["caddy"]
    add("Edge: Caddy", "good" if caddy else "critical",
        "Serving traffic on port " + os.environ.get("PORT", "8080") if caddy else "Not running: no traffic is being inspected.",
        {"version": _caddy_ver(), "admin API": config.CADDY_ADMIN})
    last = eng.get("last_audit")
    last_req = (db.one("SELECT MAX(ts) AS t FROM events") or {}).get("t")
    if not caddy:
        st, det = "critical", "Unavailable while the edge is down."
    elif s["engine_mode"] == "Off":
        st, det = "warning", "Rule engine is switched off in settings."
    elif last:
        st, det = "good", f"Rule engine {prod.get('rule_engine') or s['engine_mode']}; decisions are being recorded."
    else:
        st, det = "warning", "Loaded, but no requests inspected yet."
    add("WAF engine: Coraza", st, det, {"mode": s["engine_mode"], "connector": prod.get("connector") or "coraza-caddy"})
    add("Rule set: OWASP CRS", "good" if eng.get("crs") else ("warning" if caddy else "critical"),
        f"{eng.get('crs') or 'version reported after the first inspected request'}; paranoia level {s['paranoia']}, inbound threshold {s['inbound_threshold']}.",
        {"custom/learned rules": (db.one("SELECT COUNT(*) AS n FROM custom_rules WHERE enabled=1") or {}).get("n", 0)})
    lag = (last_req - last) if (last and last_req) else None
    pend = (db.one("SELECT COUNT(*) AS n FROM events WHERE verdict='pending'") or {}).get("n", 0)
    add("Audit pipeline", "good" if (last and (lag is None or lag < 30)) else ("warning" if caddy else "critical"),
        ("Coraza audit records are being ingested." if last else "Waiting for the first audit record.") +
        (f" Last parsing error: {eng['last_audit_error']}" if eng.get("last_audit_error") else ""),
        {"last record": round(now - last) if last else None, "pending decisions": pend, "audit log bytes": _size(config.AUDIT_LOG)})
    tr = learning.status
    add("ML model", "good" if learning.active_version() else "warning",
        f"Active model {learning.active_version() or '(training…)'}; mode {s['ml_mode']} at {s['ml_threshold']}." + (f" Training: {round(tr['progress'] * 100)}%." if tr["state"] == "training" else ""),
        {"training": tr["state"]})
    up = os.environ.get("CAIRNWALL_UPSTREAM", "127.0.0.1:9100")
    ok, ms = _tcp(up)
    add("Protected application", "good" if ok else "critical", f"Upstream {up} {'reachable' if ok else 'NOT reachable: the edge will return 502'}.", {"connect ms": ms})
    du = shutil.disk_usage(config.DATA_DIR)
    free_pct = du.free / du.total * 100
    add("Storage", "good" if free_pct > 10 else "warning", f"Data directory {config.DATA_DIR}.",
        {"database MB": round(_size(config.DB_PATH) / 1e6, 1), "events": (db.one("SELECT COUNT(*) AS n FROM events") or {}).get("n"), "disk free %": round(free_pct, 1)})
    add("Control plane", "good", f"Cairnwall {__version__} on Python {platform.python_version()}.",
        {"uptime s": round(now - STARTED), "threads": threading.active_count(), "pid": os.getpid()})
    worst = "critical" if any(c["status"] == "critical" for c in comps) else "warning" if any(c["status"] == "warning" for c in comps) else "good"
    return {"status": worst, "time": now, "components": comps,
            "rate_per_min": (db.one("SELECT COUNT(*) AS n FROM events WHERE ts >= ?", (now - 60,)) or {}).get("n", 0)}
