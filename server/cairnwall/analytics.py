"""Aggregations over recorded events: overview, attacker profiles, campaigns and anomaly detection."""

import json
import math
import time

from . import db, enrich

FLAG = "(category IS NOT NULL AND category != '') "


def _since(window):
    return time.time() - window


def overview(window=3600 * 24, buckets=48):
    t0 = _since(window)
    rows = db.q("SELECT ts, verdict, blocked_by, crs_score, ml_score, category, ip FROM events WHERE ts >= ? AND verdict != 'pending'", (t0,))
    step = window / buckets
    series = [{"t": int((t0 + i * step) * 1000), "requests": 0, "blocked": 0, "flagged_allowed": 0} for i in range(buckets)]
    cats, by, agree = {}, {}, {"both": 0, "crs-only": 0, "ml-only": 0}
    ips = set()
    blocked = flagged_allowed = 0
    for r in rows:
        i = min(buckets - 1, int((r["ts"] - t0) / step))
        series[i]["requests"] += 1
        ips.add(r["ip"])
        crs_hit = (r["crs_score"] or 0) >= 5
        ml_hit = (r["ml_score"] or 0) >= 50
        if crs_hit and ml_hit:
            agree["both"] += 1
        elif crs_hit:
            agree["crs-only"] += 1
        elif ml_hit:
            agree["ml-only"] += 1
        if r["verdict"] == "blocked":
            blocked += 1
            series[i]["blocked"] += 1
            for p in (r["blocked_by"] or "other").split("+"):
                by[p] = by.get(p, 0) + 1
        elif r["category"]:
            flagged_allowed += 1
            series[i]["flagged_allowed"] += 1
        if r["category"]:
            cats[r["category"]] = cats.get(r["category"], 0) + 1
    labelled = db.one("SELECT SUM(label='malicious') AS mal, SUM(label='benign') AS ben, SUM(label IS NOT NULL AND label_by NOT LIKE 'auto:%') AS analyst FROM events")
    return {
        "window": window, "requests": len(rows), "blocked": blocked, "flagged_allowed": flagged_allowed, "unique_ips": len(ips),
        "series": series,
        "categories": sorted(({"key": k, "label": enrich.CATEGORIES.get(k, {}).get("label", k), "count": v} for k, v in cats.items()), key=lambda x: -x["count"]),
        "blocked_by": by, "agreement": agree,
        "labels": {k: (labelled or {}).get(k) or 0 for k in ("mal", "ben", "analyst")},
        "top_rules": top_rules(t0),
    }


def traffic(window=86400, buckets=48):
    """Real traffic breakdowns: decisions over time, status codes, methods, paths, clients, user agents, ML score spread."""
    from urllib.parse import urlsplit
    t0 = _since(window)
    rows = db.q("SELECT ts, ip, method, host, uri, ua, status, verdict, category, ml_score FROM events WHERE ts >= ? AND verdict != 'pending'", (t0,))
    step = window / buckets
    series = [{"t": int((t0 + i * step) * 1000), "allowed": 0, "blocked": 0} for i in range(buckets)]
    status, methods, paths, ips, agents, hosts = {}, {}, {}, {}, {}, {}
    hist = [0] * 10
    for r in rows:
        i = min(buckets - 1, int((r["ts"] - t0) / step))
        series[i]["blocked" if r["verdict"] == "blocked" else "allowed"] += 1
        sc = r["status"] or 0
        k = f"{sc // 100}xx" if sc else "unknown"
        status[k] = status.get(k, 0) + 1
        methods[r["method"] or "?"] = methods.get(r["method"] or "?", 0) + 1
        path = urlsplit(r["uri"] or "/").path or "/"
        p = paths.setdefault(path, {"path": path, "requests": 0, "blocked": 0, "attacks": 0})
        p["requests"] += 1
        p["blocked"] += r["verdict"] == "blocked"
        p["attacks"] += bool(r["category"])
        c = ips.setdefault(r["ip"] or "?", {"ip": r["ip"] or "?", "requests": 0, "blocked": 0, "attacks": 0, "last": 0})
        c["requests"] += 1
        c["blocked"] += r["verdict"] == "blocked"
        c["attacks"] += bool(r["category"])
        c["last"] = max(c["last"], r["ts"])
        a = enrich.ua_tool(r["ua"]) or _ua_family(r["ua"])
        agents[a] = agents.get(a, 0) + 1
        hosts[r["host"] or "?"] = hosts.get(r["host"] or "?", 0) + 1
        if r["ml_score"] is not None:
            hist[min(9, int(r["ml_score"] // 10))] += 1
    top = lambda d, n=12: sorted(({"key": k, "count": v} for k, v in d.items()), key=lambda x: -x["count"])[:n]
    return {
        "window": window, "requests": len(rows), "series": series, "status": top(status), "methods": top(methods),
        "paths": sorted(paths.values(), key=lambda x: -x["requests"])[:25], "clients": sorted(ips.values(), key=lambda x: -x["requests"])[:25],
        "agents": top(agents), "hosts": top(hosts, 6), "ml_histogram": [{"bucket": f"{i * 10}-{i * 10 + 9}", "count": c} for i, c in enumerate(hist)],
    }


def _ua_family(ua):
    u = (ua or "").lower()
    if not u:
        return "(none)"
    for k, name in (("googlebot", "Googlebot"), ("bingbot", "Bingbot"), ("bot", "Other bot"), ("edg/", "Edge"), ("chrome", "Chrome"), ("firefox", "Firefox"),
                    ("safari", "Safari"), ("okhttp", "okhttp"), ("postman", "Postman"), ("powershell", "PowerShell")):
        if k in u:
            return name
    return "Other"


def top_rules(t0, n=10):
    counts, msgs = {}, {}
    for r in db.q("SELECT rules FROM events WHERE ts >= ? AND rules != '[]'", (t0,)):
        for m in json.loads(r["rules"]):
            rid = m["id"]
            if rid in enrich.SCORING_RULES:
                continue
            counts[rid] = counts.get(rid, 0) + 1
            msgs[rid] = m.get("msg", "")
    return [{"id": k, "msg": msgs[k], "count": v, "category": enrich.rule_category(k)} for k, v in sorted(counts.items(), key=lambda x: -x[1])[:n]]


def attackers(window=3600 * 24 * 7, limit=100):
    rows = db.q(f"SELECT ts, ip, verdict, category, ua, uri, label FROM events WHERE ts >= ? AND ({FLAG} OR label='malicious')", (_since(window),))
    prof = {}
    for r in rows:
        p = prof.setdefault(r["ip"], {"ip": r["ip"], "events": 0, "blocked": 0, "allowed": 0, "categories": {}, "first": r["ts"], "last": r["ts"],
                                       "tools": set(), "paths": set(), "confirmed": 0})
        p["events"] += 1
        p["blocked" if r["verdict"] == "blocked" else "allowed"] += 1
        if r["category"]:
            p["categories"][r["category"]] = p["categories"].get(r["category"], 0) + 1
        p["first"], p["last"] = min(p["first"], r["ts"]), max(p["last"], r["ts"])
        t = enrich.ua_tool(r["ua"])
        if t:
            p["tools"].add(t)
        if len(p["paths"]) < 6:
            p["paths"].add((r["uri"] or "").split("?")[0])
        if r["label"] == "malicious":
            p["confirmed"] += 1
    listed = {r["ip"]: r["list"] for r in db.q("SELECT ip, list FROM iplists")}
    out = []
    for p in prof.values():
        risk = min(100, round(10 * math.log2(1 + p["events"]) + 15 * len(p["categories"]) + 25 * (p["allowed"] > 0) + 10 * bool(p["tools"]) + 10 * (p["confirmed"] > 0)))
        out.append({**p, "tools": sorted(p["tools"]), "paths": sorted(p["paths"]), "risk": risk, "listed": listed.get(p["ip"]),
                    "categories": [{"key": k, "label": enrich.CATEGORIES.get(k, {}).get("label", k), "count": v} for k, v in sorted(p["categories"].items(), key=lambda x: -x[1])]})
    return sorted(out, key=lambda x: (-x["risk"], -x["events"]))[:limit]


def campaigns(window=3600 * 24 * 7, gap=1800):
    """Group flagged events from one source into bursts separated by more than `gap` seconds."""
    rows = db.q(f"SELECT id, ts, ip, verdict, category, ua FROM events WHERE ts >= ? AND {FLAG} ORDER BY ip, ts", (_since(window),))
    out, cur = [], None
    for r in rows:
        if cur and r["ip"] == cur["ip"] and r["ts"] - cur["end"] <= gap:
            cur["end"] = r["ts"]
            cur["events"] += 1
            cur["blocked"] += r["verdict"] == "blocked"
            cur["cats"].add(r["category"])
            cur["last_id"] = r["id"]
        else:
            if cur:
                out.append(cur)
            cur = {"ip": r["ip"], "start": r["ts"], "end": r["ts"], "events": 1, "blocked": int(r["verdict"] == "blocked"),
                   "cats": {r["category"]}, "tool": enrich.ua_tool(r["ua"]), "first_id": r["id"], "last_id": r["id"]}
    if cur:
        out.append(cur)
    res = []
    for c in out:
        if c["events"] < 3:
            continue
        cats = sorted(c["cats"])
        labels = [enrich.CATEGORIES.get(k, {}).get("label", k) for k in cats]
        dur = max(1, c["end"] - c["start"])
        kind = "multi-vector probing" if len(cats) >= 3 else "focused attack"
        res.append({
            "id": f"CMP-{c['ip']}-{int(c['start'])}", "ip": c["ip"], "start": c["start"], "end": c["end"], "events": c["events"],
            "blocked": c["blocked"], "categories": labels, "tool": c["tool"], "kind": kind,
            "summary": (f"{c['events']} attack requests from {c['ip']} over {_dur(dur)}: {kind} ({', '.join(labels)})"
                        + (f", using {c['tool']}" if c["tool"] else "") + f". {c['blocked']} blocked, {c['events'] - c['blocked']} allowed."),
        })
    return sorted(res, key=lambda x: -x["end"])


def _dur(s):
    return f"{int(s)}s" if s < 90 else f"{int(s // 60)} min" if s < 5400 else f"{s / 3600:.1f} h"


def anomalies(window=3600 * 6, step=60):
    """EWMA z-score on per-minute request and attack counts; flags sudden spikes."""
    t0 = _since(window)
    n = int(window // step)
    req = [0] * n
    att = [0] * n
    for r in db.q("SELECT ts, category FROM events WHERE ts >= ?", (t0,)):
        i = min(n - 1, int((r["ts"] - t0) // step))
        req[i] += 1
        if r["category"]:
            att[i] += 1
    out = []
    for name, series, floor in (("request rate", req, 30), ("attack rate", att, 8)):
        mean, var = None, 0.0
        alpha = 0.1
        for i, v in enumerate(series):
            if mean is None:
                mean = float(v)
                continue
            sd = math.sqrt(var) if var > 0 else 1.0
            z = (v - mean) / max(sd, 1.0)
            if z > 4 and v >= floor:
                out.append({"ts": t0 + i * step, "metric": name, "value": v, "baseline": round(mean, 1), "z": round(z, 1),
                            "text": f"Spike in {name}: {v}/min against a baseline of {mean:.1f}/min (z = {z:.1f})."})
            diff = v - mean
            mean += alpha * diff
            var = (1 - alpha) * (var + alpha * diff * diff)
    return sorted(out, key=lambda x: -x["ts"])[:50]
