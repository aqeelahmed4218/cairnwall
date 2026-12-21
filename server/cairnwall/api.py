"""HTTP API for the Cairnwall console (stdlib only).

Security notes:
- In deployment this listens on 127.0.0.1 only; Caddy fronts it with HTTP basic auth.
- Mutating requests require the X-Cairnwall-Client header. Browsers cannot add a custom header
  cross-site without a CORS preflight (which we never grant), so this blocks CSRF.
"""

import ipaddress
import json
import mimetypes
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import analytics, assistant, config, db, engine, enrich, incidents, ingest, learning, posture, ruletest, system

STATIC_DIRS = ("css", "js", "assets")
ROUTES = []


def route(method, pattern):
    rx = re.compile("^" + pattern + "$")

    def deco(fn):
        ROUTES.append((method, rx, fn))
        return fn
    return deco


class HttpError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


# ------------------------------------------------------------------------------------- helpers
def event_summary(e):
    rules = json.loads(e.get("rules") or "[]")
    return {
        "id": e["id"], "ts": e["ts"], "ip": e["ip"], "method": e["method"], "host": e["host"], "uri": e["uri"], "status": e["status"],
        "verdict": e["verdict"], "blocked_by": e["blocked_by"], "crs_score": e["crs_score"], "ml_score": e["ml_score"],
        "ml_class": e["ml_class"], "ml_body_score": e.get("ml_body_score"), "category": e["category"],
        "category_label": enrich.CATEGORIES.get(e["category"] or "", {}).get("label"), "severity": e["severity"],
        "label": e["label"], "label_by": e["label_by"], "tool": enrich.ua_tool(e["ua"]), "preview": enrich.payload_preview(e),
        "rule_ids": [r["id"] for r in rules if r["id"] not in enrich.SCORING_RULES][:8], "ua": e["ua"],
    }


def _int(v, default, lo=None, hi=None):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


# ------------------------------------------------------------------------------------- routes
@route("GET", r"/api/status")
def r_status(h, m, q, body):
    s = db.settings()
    eng = engine.status()
    eng.pop("files", None)
    return {"ok": True, "time": time.time(), "engine": eng, "model": {"version": learning.active_version(), "training": learning.status},
            "settings": s, "events": db.one("SELECT COUNT(*) AS n FROM events")["n"]}


@route("GET", r"/api/overview")
def r_overview(h, m, q, body):
    w = _int(q.get("window"), 86400, 300, 86400 * 30)
    return analytics.overview(window=w)


@route("GET", r"/api/events")
def r_events(h, m, q, body):
    where, args = ["verdict != 'pending'"], []
    if q.get("since"):
        where.append("ts > ?")
        args.append(float(q["since"]))
    if q.get("verdict") in ("blocked", "allowed"):
        where.append("verdict = ?")
        args.append(q["verdict"])
    if q.get("flagged") == "1":
        where.append("(category IS NOT NULL OR label='malicious')")
    if q.get("category"):
        where.append("category = ?")
        args.append(q["category"])
    if q.get("label") in ("malicious", "benign"):
        where.append("label = ?")
        args.append(q["label"])
    elif q.get("label") == "none":
        where.append("label IS NULL")
    if q.get("ip"):
        where.append("ip = ?")
        args.append(q["ip"])
    if q.get("q"):
        where.append("(uri LIKE ? OR ip LIKE ? OR ua LIKE ? OR body LIKE ? OR id = ?)")
        like = f"%{q['q']}%"
        args += [like, like, like, like, q["q"]]
    limit = _int(q.get("limit"), 200, 1, 2000)
    rows = db.q(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?", (*args, limit))
    return {"events": [event_summary(r) for r in rows]}


@route("GET", r"/api/events/(?P<id>[\w-]+)")
def r_event(h, m, q, body):
    e = db.one("SELECT * FROM events WHERE id=?", (m["id"],))
    if not e:
        raise HttpError(404, "event not found")
    try:
        headers = json.loads(e["headers"] or "{}")
    except ValueError:
        headers = {}
    detail = learning.explain(e["method"], e["uri"], headers, e["body"] or "")
    out = event_summary(e)
    out.update({
        "headers": headers, "body": e["body"], "rules": json.loads(e["rules"] or "[]"), "ml_version": e["ml_version"],
        "ml_detail": detail, "explanation": enrich.explain({**e, "rules": json.loads(e["rules"] or "[]")}, detail),
        "decoded": enrich.decoded_layers(enrich.payload_preview(e)),
        "related": db.one("SELECT COUNT(*) AS n, SUM(verdict='blocked') AS b FROM events WHERE ip=? AND ts > ?", (e["ip"], time.time() - 86400)),
        "label_category": e["label_category"], "label_ts": e["label_ts"],
    })
    return out


@route("POST", r"/api/events/(?P<id>[\w-]+)/label")
def r_label(h, m, q, body):
    label = body.get("label")
    cat = body.get("category") or None
    if cat and cat not in enrich.CATEGORIES:
        raise HttpError(400, "unknown category")
    try:
        ev = learning.label_event(m["id"], label, cat, actor=h.actor, note=str(body.get("note", ""))[:500])
    except ValueError as e:
        raise HttpError(400, str(e))
    if not ev:
        raise HttpError(404, "event not found")
    return {"ok": True, "suggestions": db.q("SELECT id, kind, title FROM suggestions WHERE status='pending' AND evidence LIKE ?", (f'%"{m["id"]}"%',))}


@route("GET", r"/api/attackers")
def r_attackers(h, m, q, body):
    return {"attackers": analytics.attackers()}


@route("GET", r"/api/campaigns")
def r_campaigns(h, m, q, body):
    return {"campaigns": analytics.campaigns()}


@route("GET", r"/api/anomalies")
def r_anomalies(h, m, q, body):
    return {"anomalies": analytics.anomalies()}


@route("GET", r"/api/model")
def r_model(h, m, q, body):
    rows = db.q("SELECT * FROM models ORDER BY created DESC LIMIT 30")
    for r in rows:
        r["metrics"] = json.loads(r["metrics"] or "{}")
        r["info"] = json.loads(r["info"] or "{}")
        r.pop("path", None)
    counts = db.one("SELECT SUM(label='malicious' AND label_by NOT LIKE 'auto:%') AS mal, SUM(label='benign') AS ben, "
                    "SUM(label_by LIKE 'auto:%') AS weak FROM events")
    since = db.meta_get("labels_at_last_train", 0)
    analyst = (counts["mal"] or 0) + (counts["ben"] or 0)
    return {"active": learning.active_version(), "training": learning.status, "versions": rows,
            "labels": {"malicious": counts["mal"] or 0, "benign": counts["ben"] or 0, "weak": counts["weak"] or 0,
                       "new_since_train": max(0, analyst - since)}}


@route("POST", r"/api/model/retrain")
def r_retrain(h, m, q, body):
    try:
        learning.start_retrain(h.actor)
    except RuntimeError as e:
        raise HttpError(409, str(e))
    return {"ok": True}


@route("POST", r"/api/model/(?P<v>[\w-]+)/(?P<act>promote|reject)")
def r_model_decide(h, m, q, body):
    row = db.one("SELECT * FROM models WHERE version=?", (m["v"],))
    if not row:
        raise HttpError(404, "model not found")
    if m["act"] == "promote":
        info = json.loads(row["info"] or "{}")
        if not (info.get("gate") or {}).get("passed", True) and not body.get("override_reason"):
            raise HttpError(409, "This candidate failed the evaluation gate. Provide override_reason to promote anyway.")
        learning.promote(m["v"], h.actor)
        if body.get("override_reason"):
            db.audit(h.actor, "model.gate_override", m["v"], body["override_reason"][:500])
    else:
        learning.reject(m["v"], h.actor, str(body.get("note", ""))[:500])
    return {"ok": True, "active": learning.active_version()}


@route("GET", r"/api/suggestions")
def r_suggestions(h, m, q, body):
    rows = db.q("SELECT * FROM suggestions ORDER BY created DESC LIMIT 200")
    for r in rows:
        r["evidence"] = json.loads(r["evidence"] or "{}")
        r["backtest"] = json.loads(r["backtest"] or "{}")
    return {"suggestions": rows}


@route("POST", r"/api/suggestions/(?P<id>[\w-]+)/(?P<act>approve|reject)")
def r_suggestion_decide(h, m, q, body):
    s = db.one("SELECT * FROM suggestions WHERE id=?", (m["id"],))
    if not s or s["status"] != "pending":
        raise HttpError(404, "pending suggestion not found")
    if m["act"] == "reject":
        db.x("UPDATE suggestions SET status='rejected', decided_by=?, decided_ts=? WHERE id=?", (h.actor, time.time(), m["id"]))
        db.audit(h.actor, "suggestion.rejected", m["id"], body.get("note", ""))
        return {"ok": True}
    rid = int(re.search(r"id:(\d+)", s["rule"]).group(1))
    db.x("INSERT OR REPLACE INTO custom_rules(id, created, kind, title, rule, enabled, source) VALUES(?,?,?,?,?,1,?)",
         (rid, time.time(), s["kind"], s["title"], s["rule"], f"suggestion {s['id']} approved by {h.actor}"))
    res = engine.apply(h.actor)
    if not res["ok"]:
        db.x("DELETE FROM custom_rules WHERE id=?", (rid,))
        engine.write(engine.render())
        raise HttpError(422, res["message"])
    db.x("UPDATE suggestions SET status='deployed', decided_by=?, decided_ts=? WHERE id=?", (h.actor, time.time(), m["id"]))
    db.audit(h.actor, "suggestion.deployed", m["id"], s["rule"])
    return {"ok": True, "engine": res}


SETTING_RULES = {
    "engine_mode": lambda v: v in ("On", "DetectionOnly", "Off"),
    "paranoia": lambda v: isinstance(v, int) and 1 <= v <= 4,
    "inbound_threshold": lambda v: isinstance(v, int) and 1 <= v <= 100,
    "ml_mode": lambda v: v in ("off", "monitor", "assist", "block"),
    "ml_threshold": lambda v: isinstance(v, int) and 50 <= v <= 100,
    "auto_label_crs": lambda v: isinstance(v, bool),
    "auto_retrain_after": lambda v: isinstance(v, int) and 0 <= v <= 1000,
    "auto_promote": lambda v: isinstance(v, bool),
}


@route("GET", r"/api/config")
def r_config(h, m, q, body):
    return {"settings": db.settings(), "engine": engine.status(), "rules": db.q("SELECT * FROM custom_rules ORDER BY id"),
            "iplists": db.q("SELECT * FROM iplists ORDER BY created DESC")}


@route("POST", r"/api/config")
def r_config_set(h, m, q, body):
    vals = {}
    for k, v in (body.get("settings") or {}).items():
        if k not in SETTING_RULES or not SETTING_RULES[k](v):
            raise HttpError(400, f"invalid value for {k}")
        vals[k] = v
    before = db.settings()
    db.set_settings(vals)
    res = engine.apply(h.actor)
    if not res["ok"]:
        db.set_settings({k: before[k] for k in vals})
        engine.write(engine.render())
        raise HttpError(422, res["message"])
    db.audit(h.actor, "settings.changed", "", {k: [before.get(k), v] for k, v in vals.items()})
    return {"ok": True, "engine": res, "settings": db.settings()}


@route("POST", r"/api/iplists")
def r_ip_add(h, m, q, body):
    try:
        ip = str(ipaddress.ip_address(str(body.get("ip", "")).strip()))
    except ValueError:
        raise HttpError(400, "not a valid IP address")
    lst = body.get("list")
    if lst not in ("block", "allow"):
        raise HttpError(400, "list must be block or allow")
    ttl = _int(body.get("ttl_hours"), 0, 0, 24 * 365)
    db.x("INSERT OR REPLACE INTO iplists(ip, list, reason, created, expires) VALUES(?,?,?,?,?)",
         (ip, lst, str(body.get("reason", ""))[:200], time.time(), time.time() + ttl * 3600 if ttl else None))
    db.audit(h.actor, f"ip.{lst}", ip, body.get("reason", ""))
    return {"ok": True}


@route("DELETE", r"/api/iplists/(?P<ip>[0-9a-fA-F:.]+)")
def r_ip_del(h, m, q, body):
    db.x("DELETE FROM iplists WHERE ip=?", (m["ip"],))
    db.audit(h.actor, "ip.removed", m["ip"])
    return {"ok": True}


_RULE_OK = re.compile(r"^Sec(Rule|Action) .*\bid:(\d+)\b")


def _check_rule_text(rule):
    """One SecRule/SecAction line, or a chain of SecRule lines (every line but the last carries `chain`)."""
    lines = [l.strip() for l in rule.replace("\r", "").split("\n") if l.strip()]
    mm = _RULE_OK.match(lines[0]) if lines else None
    bad = re.search(r"\b(Include|SecRuleEngine|SecAuditLog|SecRequestBodyAccess|SecRuleRemove)\w*", rule)
    if not mm or bad or len(lines) > 6:
        return None
    for i, l in enumerate(lines):
        if not l.startswith("SecRule " if i else ("SecRule ", "SecAction ")):
            return None
        if i < len(lines) - 1 and "chain" not in l:
            return None
    return int(mm.group(2)), "\n".join(lines)


@route("GET", r"/api/rules/meta")
def r_rules_meta(h, m, q, body):
    ids = [r["id"] for r in db.q("SELECT id FROM custom_rules WHERE id >= 1100000 AND id < 1200000")]
    return {"next_id": max(ids + [1150000]) + 1, "variables": ruletest.VARIABLES, "operators": ruletest.OPERATORS, "transforms": ruletest.TRANSFORMS}


@route("POST", r"/api/rules/backtest")
def r_rules_backtest(h, m, q, body):
    conds = body.get("conditions") or []
    tfs = body.get("transforms") or []
    try:
        ruletest.validate(conds, tfs)
    except (ValueError, re.error) as e:
        raise HttpError(400, str(e))
    limit = _int(body.get("limit"), 5000, 1, 20000)
    evs = db.q("SELECT id, ts, ip, method, uri, headers, body, verdict, label, category FROM events WHERE verdict != 'pending' ORDER BY ts DESC LIMIT ?", (limit,))
    hits, stats = [], {"checked": len(evs), "matches": 0, "blocked": 0, "allowed": 0, "labelled_malicious": 0, "labelled_benign": 0, "allowed_unflagged": 0}
    for e in evs:
        v = ruletest.evaluate(e, conds, tfs)
        if v is None:
            continue
        stats["matches"] += 1
        stats["blocked" if e["verdict"] == "blocked" else "allowed"] += 1
        if e["label"] == "malicious":
            stats["labelled_malicious"] += 1
        elif e["label"] == "benign":
            stats["labelled_benign"] += 1
        if e["verdict"] == "allowed" and not e["category"]:
            stats["allowed_unflagged"] += 1
        if len(hits) < 25:
            hits.append({"id": e["id"], "ts": e["ts"], "ip": e["ip"], "method": e["method"], "uri": e["uri"], "verdict": e["verdict"],
                         "label": e["label"], "category": e["category"], "matched": str(v)[:200]})
    return {"stats": stats, "samples": hits}


@route("POST", r"/api/rules")
def r_rule_add(h, m, q, body):
    title = str(body.get("title", "")).strip()[:120] or "Custom rule"
    chk = _check_rule_text(str(body.get("rule", "")).strip())
    if not chk:
        raise HttpError(400, "Provide one SecRule/SecAction line with an id, or a SecRule chain (Include and engine directives are not allowed).")
    rid, rule = chk
    if not 1100000 <= rid <= 1199999:
        raise HttpError(400, "Custom rule ids must be between 1100000 and 1199999.")
    if db.one("SELECT 1 FROM custom_rules WHERE id=?", (rid,)):
        raise HttpError(409, f"Rule id {rid} already exists.")
    db.x("INSERT INTO custom_rules(id, created, kind, title, rule, enabled, source) VALUES(?,?,?,?,?,1,?)",
         (rid, time.time(), "rule", title, rule, f"written by {h.actor}"))
    res = engine.apply(h.actor)
    if not res["ok"]:
        db.x("DELETE FROM custom_rules WHERE id=?", (rid,))
        engine.write(engine.render())
        raise HttpError(422, res["message"])
    return {"ok": True, "engine": res}


@route("POST", r"/api/rules/(?P<id>\d+)/(?P<act>enable|disable|delete)")
def r_rule_act(h, m, q, body):
    rid = int(m["id"])
    if m["act"] == "delete":
        db.x("DELETE FROM custom_rules WHERE id=?", (rid,))
    else:
        db.x("UPDATE custom_rules SET enabled=? WHERE id=?", (1 if m["act"] == "enable" else 0, rid))
    db.audit(h.actor, f"rule.{m['act']}", str(rid))
    return {"ok": True, "engine": engine.apply(h.actor)}


@route("POST", r"/api/test")
def r_test(h, m, q, body):
    method = str(body.get("method", "GET"))[:10]
    uri = str(body.get("uri", "/"))[:4000]
    hdrs = {str(k)[:100]: str(v)[:2000] for k, v in (body.get("headers") or {}).items()}
    payload = str(body.get("body", ""))[:20000]
    pred = learning.score(method, uri, hdrs, payload)
    detail = learning.explain(method, uri, hdrs, payload)
    return {"prediction": pred, "detail": detail, "decoded": enrich.decoded_layers(uri + (" " + payload if payload else ""))}


@route("GET", r"/api/traffic")
def r_traffic(h, m, q, body):
    return analytics.traffic(window=_int(q.get("window"), 86400, 300, 86400 * 30))


@route("GET", r"/api/health")
def r_health(h, m, q, body):
    return system.health()


@route("POST", r"/api/engine/reload")
def r_reload(h, m, q, body):
    res = engine.apply(h.actor)
    if not res["ok"]:
        raise HttpError(422, res["message"])
    return res


@route("GET", r"/api/report")
def r_report(h, m, q, body):
    w = _int(q.get("window"), 86400, 300, 86400 * 30)
    t0 = time.time() - w
    mdl = db.one("SELECT version, metrics, created FROM models WHERE status='active'") or {}
    metrics = json.loads(mdl.get("metrics") or "{}")
    return {
        "generated": time.time(), "window": w, "overview": analytics.overview(window=w), "traffic": analytics.traffic(window=w),
        "attackers": analytics.attackers(window=w)[:15], "campaigns": analytics.campaigns(window=w)[:15],
        "settings": db.settings(), "engine": {k: v for k, v in engine.status().items() if k != "files"},
        "model": {"version": mdl.get("version"), "trained": mdl.get("created"), "benchmark": (metrics.get("benchmark") or {}).get("thresholds", {}).get("90")},
        "changes": db.q("SELECT ts, actor, action, target FROM audit WHERE ts >= ? ORDER BY ts DESC LIMIT 100", (t0,)),
        "rules": db.q("SELECT id, kind, title, enabled, source, created FROM custom_rules ORDER BY id"),
    }


@route("GET", r"/api/incidents")
def r_incidents(h, m, q, body):
    return incidents.listing()


@route("POST", r"/api/incidents")
def r_incident_new(h, m, q, body):
    try:
        if body.get("campaign"):
            iid = incidents.from_campaign(str(body["campaign"]), h.actor)
        else:
            iid = incidents.create(str(body.get("title") or "Incident")[:160], [str(x) for x in body.get("events") or []], h.actor)
    except (KeyError, ValueError) as e:
        raise HttpError(400, str(e).strip("'"))
    return {"ok": True, "id": iid}


@route("GET", r"/api/incidents/(?P<id>INC-\d+)")
def r_incident(h, m, q, body):
    inc = incidents.get(m["id"])
    if not inc:
        raise HttpError(404, "incident not found")
    return inc


@route("POST", r"/api/incidents/(?P<id>INC-\d+)")
def r_incident_update(h, m, q, body):
    try:
        incidents.update(m["id"], h.actor, status=body.get("status"), assignee=body.get("assignee"), note=body.get("note"), title=body.get("title"))
    except KeyError:
        raise HttpError(404, "incident not found")
    except ValueError as e:
        raise HttpError(400, str(e))
    return {"ok": True}


@route("POST", r"/api/incidents/(?P<id>INC-\d+)/(?P<act>block|events)")
def r_incident_act(h, m, q, body):
    try:
        if m["act"] == "block":
            return {"ok": True, "blocked": incidents.block_ips(m["id"], h.actor, [str(x) for x in body.get("ips") or []], _int(body.get("hours"), 24, 0, 24 * 365))}
        return {"ok": True, "added": incidents.add_events(m["id"], h.actor, [str(x) for x in body.get("events") or []])}
    except KeyError:
        raise HttpError(404, "incident not found")


@route("POST", r"/api/assistant/ask")
def r_ask(h, m, q, body):
    return assistant.ask(str(body.get("q", "")))


@route("GET", r"/api/assistant/briefing")
def r_briefing(h, m, q, body):
    return assistant.briefing(_int(q.get("window"), 86400, 3600, 86400 * 30))


@route("GET", r"/api/posture")
def r_posture(h, m, q, body):
    return {**posture.compute(), **posture.owasp(_int(q.get("window"), 604800, 3600, 86400 * 30))}


@route("GET", r"/api/audit")
def r_audit(h, m, q, body):
    return {"audit": db.q("SELECT * FROM audit ORDER BY id DESC LIMIT 300")}


# ------------------------------------------------------------------------------------- server
class Handler(BaseHTTPRequestHandler):
    server_version = "Cairnwall"
    sys_version = ""
    protocol_version = "HTTP/1.1"   # keep-alive: fewer resets on Windows, and Caddy reuses connections for /ml/check

    def log_message(self, fmt, *args):
        pass

    @property
    def actor(self):
        return (self.headers.get("X-Cairnwall-User") or "admin")[:64]

    def _send(self, status, payload, ctype="application/json", extra=None):
        data = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _dispatch(self, method):
        sp = urlsplit(self.path)
        path = sp.path
        if path == "/ml/check":
            st, hdrs, body = ingest.check(dict(self.headers.items()))
            return self._send(st, body, hdrs.pop("Content-Type", "text/plain"), hdrs)
        if path.startswith("/api/"):
            q = {k: v[0] for k, v in parse_qs(sp.query).items()}
            body = {}
            if method in ("POST", "DELETE"):
                if self.headers.get("X-Cairnwall-Client") != "console":
                    self.close_connection = True   # body not read: do not reuse this connection
                    return self._send(403, {"error": "missing X-Cairnwall-Client header (CSRF protection)"})
                n = _int(self.headers.get("Content-Length"), 0, 0, 1_000_000)
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    return self._send(400, {"error": "invalid JSON"})
            for meth, rx, fn in ROUTES:
                if meth != method:
                    continue
                mm = rx.match(path)
                if mm:
                    try:
                        return self._send(200, fn(self, mm.groupdict(), q, body))
                    except HttpError as e:
                        return self._send(e.status, {"error": str(e)})
                    except Exception as e:
                        return self._send(500, {"error": f"{type(e).__name__}: {e}"})
            return self._send(404, {"error": "not found"})
        if method != "GET":
            self.close_connection = True
            return self._send(405, {"error": "method not allowed"})
        return self._static(path)

    def _static(self, path):
        if path in ("/", "/index.html"):
            f = config.UI_DIR / "index.html"
        else:
            rel = path.lstrip("/")
            if not rel.startswith(tuple(d + "/" for d in STATIC_DIRS)) or ".." in rel:
                return self._send(404, b"not found", "text/plain")
            f = (config.UI_DIR / rel).resolve()
            if config.UI_DIR not in f.parents or not f.is_file():
                return self._send(404, b"not found", "text/plain")
        ctype = mimetypes.guess_type(str(f))[0] or "application/octet-stream"
        if f.suffix == ".js":
            ctype = "text/javascript"
        return self._send(200, f.read_bytes(), ctype + ("; charset=utf-8" if ctype.startswith("text/") else ""),
                          {"Cache-Control": "no-cache"})

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")


class Server(ThreadingHTTPServer):
    request_queue_size = 256   # default backlog of 5 resets connections under parallel module loads
    daemon_threads = True


def serve(host=None, port=None):
    srv = Server((host or config.API_HOST, port or config.API_PORT), Handler)
    srv.daemon_threads = True
    return srv
