"""Event ingestion.

Every request reaches Cairnwall twice:
1. Caddy's forward_auth calls /ml/check *before* Coraza. We score the URL and headers with the ML model,
   enforce the IP blocklist, and hand back X-Cairnwall-Ml-Score + a request id as request headers.
2. Coraza evaluates OWASP CRS (plus the Cairnwall ML rule that reads that header) and writes a JSON
   audit record. The tailer below joins that record to step 1 by request id.
"""

import json
import os
import re
import threading
import time
import uuid

from . import config, db, enrich, learning

_SCORE_RE = re.compile(r"Total Score: (\d+)")
_KV_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')


def _parse_modsec_message(s):
    """Parse a ModSecurity-style log line: [id "942100"] [msg "..."] [tag "a"] [tag "b"] ..."""
    out = {}
    for k, v in _KV_RE.findall(s):
        v = v.replace('\\"', '"').replace("\\\\", "\\")
        if k == "tag":
            out.setdefault("tags", []).append(v)
        elif k not in out:
            out[k] = v
    return out
_listeners = []
_last_prune = 0


def on_event(fn):
    _listeners.append(fn)


def _emit(ev_id):
    for fn in _listeners:
        try:
            fn(ev_id)
        except Exception:
            pass


def _hget(headers, name):
    """Case-insensitive header lookup; values may be str or list."""
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v[0] if isinstance(v, list) and v else v if isinstance(v, str) else ""
    return ""


# --------------------------------------------------------------------- step 1: forward_auth
def ip_listed(ip):
    r = db.one("SELECT list, reason, expires FROM iplists WHERE ip=?", (ip,))
    if r and r["expires"] and r["expires"] < time.time():
        db.x("DELETE FROM iplists WHERE ip=?", (ip,))
        return None
    return r


def check(headers):
    """Handle a forward_auth sub-request. Returns (status, response_headers, body)."""
    method = _hget(headers, "x-forwarded-method") or "GET"
    uri = _hget(headers, "x-forwarded-uri") or "/"
    ip = _hget(headers, "x-cairnwall-client-ip") or (_hget(headers, "x-forwarded-for").split(",")[0].strip())
    host = _hget(headers, "x-forwarded-host") or _hget(headers, "host")
    ua = _hget(headers, "user-agent")
    req_id = uuid.uuid4().hex[:16]
    fwd = {k: v for k, v in headers.items() if not k.lower().startswith(("x-forwarded-", "x-cairnwall-"))}
    listed = ip_listed(ip) if ip else None
    now = time.time()
    if listed and listed["list"] == "block":
        _insert(dict(id=req_id, ts=now, ip=ip, method=method, host=host, uri=uri, ua=ua, headers=json.dumps(fwd), body="",
                     status=403, verdict="blocked", blocked_by="blocklist", crs_score=0, rules="[]",
                     category="blocklist", severity="medium"))
        body = _block_page(req_id, "Your network address has been blocked by the site's security policy.")
        return 403, {"Content-Type": "text/html; charset=utf-8", "X-Cairnwall-Req-Id": req_id}, body
    out = {"X-Cairnwall-Req-Id": req_id}
    ml = None
    try:
        ml = learning.score(method, uri, fwd, "")
    except Exception:
        ml = None
    if ml:
        out["X-Cairnwall-Ml-Score"] = str(int(round(ml["score"])))
        out["X-Cairnwall-Ml-Class"] = ml["class"]
    if listed and listed["list"] == "allow":
        out["X-Cairnwall-Allow"] = "1"
    _insert(dict(id=req_id, ts=now, ip=ip, method=method, host=host, uri=uri, ua=ua, headers=json.dumps(fwd), body="",
                 status=None, verdict="pending", blocked_by="", crs_score=0, rules="[]",
                 ml_score=ml["score"] if ml else None, ml_class=ml["class"] if ml else None, ml_version=learning.active_version(),
                 category=ml["class"] if ml and ml["score"] >= 50 else None, severity=None))
    return 200, out, b""


def _block_page(req_id, reason):
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>Request blocked</title></head>"
            f"<body style='font-family:system-ui,sans-serif;background:#f5f6f8;color:#161a21;display:grid;place-items:center;min-height:90vh'>"
            f"<div style='max-width:520px;background:#fff;border:1px solid #dde1e7;border-radius:12px;padding:32px'>"
            f"<h1 style='font-size:20px;margin:0 0 8px'>Request blocked</h1><p>{reason}</p>"
            f"<p style='color:#555d6c;font-size:13px'>Reference ID: <code>{req_id}</code><br>Protected by Cairnwall WAF</p></div></body></html>").encode()


def _insert(row):
    cols = ",".join(row)
    db.x(f"INSERT OR REPLACE INTO events({cols}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
    _emit(row["id"])


# --------------------------------------------------------------------- step 2: Coraza audit log
def parse_audit(line):
    """Parse one Coraza JSON audit record (tolerant of minor format differences between versions)."""
    d = json.loads(line)
    tx = d.get("transaction") or {}
    req = tx.get("request") or {}
    resp = tx.get("response") or {}
    headers = req.get("headers") or {}
    msgs = d.get("messages") or tx.get("messages") or []
    rules = []
    total = None
    for m in msgs:
        md = m.get("data") if isinstance(m.get("data"), dict) else None
        if not md and m.get("error_message"):
            md = _parse_modsec_message(m["error_message"])
        md = md or {}
        rid = int(md.get("id") or md.get("ruleId") or 0)
        msg = md.get("msg") or m.get("message") or ""
        data = md.get("data_match_1") or md.get("data") or ""
        if rid in (949110, 949111, 980170, 980130):
            mm = _SCORE_RE.search(str(data) + " " + msg)
            if mm:
                total = int(mm.group(1))
        tags = md.get("tags") or md.get("tag") or []
        rules.append({"id": rid, "msg": msg, "data": str(data)[:400], "severity": enrich.severity_name(md.get("severity")),
                      "tags": (tags if isinstance(tags, list) else [tags])[:8], "ver": md.get("ver", "")})
    producer = tx.get("producer") or {}
    ts = tx.get("unix_timestamp")
    if isinstance(ts, (int, float)):
        while ts > 1e11:          # Coraza reports nanoseconds; older versions seconds
            ts /= 1000.0
    status = resp.get("status") or None
    if tx.get("is_interrupted") and not status:
        status = 403
    return {
        "req_id": _hget(headers, "x-cairnwall-req-id"),
        "ts": ts,
        "ip": _hget(headers, "x-forwarded-for").split(",")[0].strip() or tx.get("client_ip"),
        "method": req.get("method"), "uri": req.get("uri"),
        "host": _hget(headers, "host"), "ua": _hget(headers, "user-agent"),
        "headers": {k: (v[0] if isinstance(v, list) and len(v) == 1 else v) for k, v in headers.items()},
        "body": (req.get("body") or "")[:8000],
        "status": status,
        "interrupted": bool(tx.get("is_interrupted")),
        "rules": rules, "total": total, "producer": producer,
    }


def _crs_points(rules):
    pts = 0
    for r in rules:
        rid = r["id"]
        if rid in enrich.SCORING_RULES or enrich.rule_category(rid) == "ml" or rid < 900000:
            continue
        pts += enrich.SEVERITY_POINTS.get(r["severity"], 0)
    return pts


def apply_audit(a):
    s = db.settings()
    rules = [r for r in a["rules"] if r["id"] and not (900000 <= r["id"] < 911000)]
    crs_only = _crs_points([r for r in rules if r["id"] < 1000000])
    custom_hit = any(1000000 <= r["id"] < 1200000 for r in rules)
    ml_rule = any(enrich.rule_category(r["id"]) == "ml" for r in rules)
    total = a["total"] if a["total"] is not None else crs_only + (5 if ml_rule and s["ml_mode"] == "block" else 3 if ml_rule and s["ml_mode"] == "assist" else 0)
    blocked = a["interrupted"] or a["status"] == 403
    by = []
    if blocked:
        if crs_only >= int(s["inbound_threshold"]):
            by.append("crs")
        if ml_rule and s["ml_mode"] in ("block", "assist"):
            by.append("ml")
        if custom_hit:
            by.append("custom")
    existing = db.one("SELECT * FROM events WHERE id=?", (a["req_id"],)) if a["req_id"] else None
    ev_id = existing["id"] if existing else uuid.uuid4().hex[:16]
    ml_score = existing["ml_score"] if existing else None
    ml_class = existing["ml_class"] if existing else None
    body_ml = None
    if a["body"] or not existing:
        try:
            body_ml = learning.score(a["method"], a["uri"], a["headers"], a["body"])
        except Exception:
            body_ml = None
        if not existing and body_ml:
            ml_score, ml_class = body_ml["score"], body_ml["class"]
    eff_ml = max(ml_score or 0, (body_ml or {}).get("score") or 0) if (ml_score is not None or body_ml) else None
    eff_class = (body_ml["class"] if body_ml and (body_ml["score"] or 0) > (ml_score or 0) else ml_class)
    cat = enrich.classify(rules, eff_class, eff_ml, "")
    verdict = "blocked" if blocked else "allowed"
    sevr = enrich.severity(cat, crs_only, eff_ml, verdict)
    row = dict(
        status=a["status"], verdict=verdict, blocked_by="+".join(by) if blocked else "", crs_score=total, rules=json.dumps(rules),
        body=a["body"], ml_body_score=body_ml["score"] if body_ml else None, ml_body_class=body_ml["class"] if body_ml else None,
        category=cat, severity=sevr,
    )
    if existing:
        db.x(f"UPDATE events SET {', '.join(k + '=?' for k in row)} WHERE id=?", (*row.values(), ev_id))
    else:
        row.update(id=ev_id, ts=a["ts"] or time.time(), ip=a["ip"], method=a["method"], host=a["host"], uri=a["uri"], ua=a["ua"],
                   headers=json.dumps(a["headers"]), ml_score=ml_score, ml_class=ml_class, ml_version=learning.active_version(), source="audit")
        db.x(f"INSERT OR REPLACE INTO events({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))
    # Weak labels: only *malicious*, only for strong CRS evidence. We never auto-label traffic as benign,
    # because that is how an attacker would poison the model (send attacks that slip through).
    if s.get("auto_label_crs") and blocked and crs_only >= 10 and cat and cat not in ("protocol", "scanner"):
        db.x("UPDATE events SET label='malicious', label_category=?, label_by='auto:crs', label_ts=? WHERE id=? AND label IS NULL",
             (cat, time.time(), ev_id))
    if a["producer"]:
        p = {k: v for k, v in a["producer"].items() if k != "stopwatch"}
        db.meta_set("producer", p)
        rs = [x for x in (p.get("rulesets") or []) if str(x).startswith("OWASP_CRS")]
        if rs:
            db.meta_set("crs_version", rs[0])
    for r in rules:
        if r.get("ver", "").startswith("OWASP_CRS"):
            db.meta_set("crs_version", r["ver"])
            break
    db.meta_set("last_audit", time.time())
    _emit(ev_id)


class AuditTailer(threading.Thread):
    daemon = True

    def __init__(self, path=None):
        super().__init__(name="audit-tailer")
        self.path = str(path or config.AUDIT_LOG)
        self.offset = db.meta_get("audit_offset", 0)
        self.errors = 0

    def run(self):
        buf = ""
        while True:
            try:
                if not os.path.exists(self.path):
                    time.sleep(1)
                    continue
                size = os.path.getsize(self.path)
                if size < self.offset:
                    self.offset, buf = 0, ""          # truncated/rotated
                if size > self.offset:
                    with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(self.offset)
                        chunk = fh.read(4 * 1024 * 1024)
                        self.offset = fh.tell()
                    buf += chunk
                    lines = buf.split("\n")
                    buf = lines.pop()
                    for line in lines:
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            apply_audit(parse_audit(line))
                        except Exception as e:  # keep tailing on a bad record
                            self.errors += 1
                            db.meta_set("last_audit_error", f"{type(e).__name__}: {e}")
                    db.meta_set("audit_offset", self.offset)
                    if self.offset > config.MAX_AUDIT_BYTES and not buf:
                        try:
                            with open(self.path, "r+", encoding="utf-8") as fh:
                                fh.truncate(0)
                            self.offset = 0
                        except OSError:
                            pass
                    continue
                finalize_pending()
                prune()
                time.sleep(0.5)
            except Exception as e:
                db.meta_set("last_audit_error", f"{type(e).__name__}: {e}")
                time.sleep(2)


def finalize_pending(max_age=20):
    """Requests that never produced an audit record (e.g. WAF engine off) are marked allowed."""
    cutoff = time.time() - max_age
    db.x("UPDATE events SET verdict='allowed', severity=COALESCE(severity,'info') WHERE verdict='pending' AND ts < ?", (cutoff,))


def prune():
    global _last_prune
    if time.time() - _last_prune < 300:
        return
    _last_prune = time.time()
    n = db.one("SELECT COUNT(*) AS n FROM events")["n"]
    if n > config.EVENT_RETENTION:
        db.x("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE label IS NULL ORDER BY ts ASC LIMIT ?)",
             (n - config.EVENT_RETENTION,))
