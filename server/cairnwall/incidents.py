"""Incidents: group related real events (usually a detected campaign) and drive them through a response workflow."""

import ipaddress
import json
import time

from . import analytics, db, enrich

STATUSES = ("new", "investigating", "contained", "resolved")
SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _next_id():
    n = db.meta_get("incident_seq", 0) + 1
    db.meta_set("incident_seq", n)
    return f"INC-{n:04d}"


def _tl(inc_id, actor, kind, text):
    db.x("INSERT INTO incident_timeline(incident_id, ts, actor, kind, text) VALUES(?,?,?,?,?)", (inc_id, time.time(), actor, kind, text))
    db.x("UPDATE incidents SET updated=? WHERE id=?", (time.time(), inc_id))


def _events(inc_id):
    return db.q("SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.id WHERE ie.incident_id=? ORDER BY e.ts", (inc_id,))


def _max_sev(evs):
    s = [e["severity"] for e in evs if e["severity"] in SEV_ORDER]
    return max(s, key=SEV_ORDER.index) if s else "medium"


def create(title, event_ids, actor, source="manual", source_ref=None):
    event_ids = [e for e in dict.fromkeys(event_ids) if e][:2000]
    if not event_ids:
        raise ValueError("an incident needs at least one event")
    found = db.q(f"SELECT id, severity FROM events WHERE id IN ({','.join('?' * len(event_ids))})", tuple(event_ids))
    if not found:
        raise ValueError("none of those events exist")
    inc_id = _next_id()
    now = time.time()
    db.x("INSERT INTO incidents(id, created, updated, title, status, severity, assignee, source, source_ref) VALUES(?,?,?,?,?,?,?,?,?)",
         (inc_id, now, now, title[:160], "new", _max_sev(found), "", source, source_ref))
    db.many("INSERT OR IGNORE INTO incident_events(incident_id, event_id) VALUES(?,?)", [(inc_id, e["id"]) for e in found])
    _tl(inc_id, actor, "created", f"Incident opened from {source}{f' {source_ref}' if source_ref else ''} with {len(found)} events.")
    db.audit(actor, "incident.created", inc_id, title)
    return inc_id


def from_campaign(cid, actor):
    c = next((x for x in analytics.campaigns(window=86400 * 30) if x["id"] == cid), None)
    if not c:
        raise KeyError("campaign not found (it may be older than 30 days)")
    rows = db.q("SELECT id, category FROM events WHERE ip=? AND ts BETWEEN ? AND ? AND category IS NOT NULL", (c["ip"], c["start"] - 1, c["end"] + 1))
    ids = [r["id"] for r in rows]
    counts = {}
    for r in rows:
        counts[r["category"]] = counts.get(r["category"], 0) + 1
    top = [enrich.CATEGORIES.get(k, {}).get("label", k) for k in sorted(counts, key=lambda k: -counts[k])[:3]]
    title = f"{c['kind'].capitalize()} from {c['ip']}: {', '.join(top)}"
    return create(title, ids, actor, "campaign", cid)


def summarize(inc, evs):
    """Local, evidence-based incident narrative (no LLM)."""
    if not evs:
        return "No events are linked to this incident."
    ips = sorted({e["ip"] for e in evs})
    cats = {}
    for e in evs:
        if e["category"]:
            cats[e["category"]] = cats.get(e["category"], 0) + 1
    blocked = sum(1 for e in evs if e["verdict"] == "blocked")
    through = [e for e in evs if e["verdict"] != "blocked"]
    tools = sorted({t for t in (enrich.ua_tool(e["ua"]) for e in evs) if t})
    paths = {}
    for e in evs:
        p = (e["uri"] or "/").split("?")[0]
        paths[p] = paths.get(p, 0) + 1
    top_paths = sorted(paths, key=lambda p: -paths[p])[:4]
    span = evs[-1]["ts"] - evs[0]["ts"]
    labels = [enrich.CATEGORIES.get(k, {}).get("label", k) for k in sorted(cats, key=lambda k: -cats[k])]
    parts = [f"{len(evs)} malicious requests from {len(ips)} source{'s' if len(ips) > 1 else ''} ({', '.join(ips[:3])}{'…' if len(ips) > 3 else ''}) "
             f"over {analytics._dur(max(1, span))}, mainly {', '.join(labels[:3]) or 'unclassified activity'}."]
    if tools:
        parts.append(f"The user-agents identify automated tooling ({', '.join(tools)}), so this looks scripted rather than a person browsing.")
    parts.append(f"Most targeted: {', '.join(top_paths)}.")
    if through:
        parts.append(f"{blocked} were blocked, but {len(through)} reached the application. Those need review: confirm whether the application is vulnerable to them, and label them so the model learns.")
    else:
        parts.append(f"All {blocked} were blocked at the edge. No attack request reached the application.")
    listed = {r["ip"] for r in db.q("SELECT ip FROM iplists WHERE list='block'")}
    open_ips = [ip for ip in ips if ip not in listed]
    if open_ips and inc["status"] != "resolved":
        parts.append(f"Suggested containment: block {', '.join(open_ips[:3])} (not yet on the blocklist).")
    return " ".join(parts)


def get(inc_id):
    inc = db.one("SELECT * FROM incidents WHERE id=?", (inc_id,))
    if not inc:
        return None
    evs = _events(inc_id)
    from .api import event_summary
    listed = {r["ip"]: r["list"] for r in db.q("SELECT ip, list FROM iplists")}
    ips = sorted({e["ip"] for e in evs})
    inc.update({
        "events": [event_summary(e) for e in evs][-500:],
        "timeline": db.q("SELECT * FROM incident_timeline WHERE incident_id=? ORDER BY ts", (inc_id,)),
        "summary": summarize(inc, evs),
        "ips": [{"ip": ip, "listed": listed.get(ip)} for ip in ips],
        "stats": {"events": len(evs), "blocked": sum(1 for e in evs if e["verdict"] == "blocked"),
                  "through": sum(1 for e in evs if e["verdict"] != "blocked"), "first": evs[0]["ts"] if evs else None, "last": evs[-1]["ts"] if evs else None},
        "mitre": sorted({(enrich.CATEGORIES[e["category"]]["mitre"][0], enrich.CATEGORIES[e["category"]]["mitre"][1]) for e in evs if e["category"] in enrich.CATEGORIES}),
    })
    return inc


def listing():
    rows = db.q("SELECT i.*, COUNT(ie.event_id) AS n FROM incidents i LEFT JOIN incident_events ie ON ie.incident_id=i.id GROUP BY i.id ORDER BY i.updated DESC")
    linked = {r["source_ref"] for r in rows if r["source"] == "campaign"}
    sugg = [c for c in analytics.campaigns(window=86400 * 7) if c["id"] not in linked]
    for c in sugg:
        c["priority"] = (c["events"] - c["blocked"]) * 5 + len(c["categories"]) * 2 + (3 if c["tool"] else 0) + min(10, c["events"] // 5)
    return {"incidents": rows, "suggested": sorted(sugg, key=lambda c: -c["priority"])[:20]}


def update(inc_id, actor, status=None, assignee=None, note=None, title=None):
    inc = db.one("SELECT * FROM incidents WHERE id=?", (inc_id,))
    if not inc:
        raise KeyError(inc_id)
    if status:
        if status not in STATUSES:
            raise ValueError("invalid status")
        if status != inc["status"]:
            db.x("UPDATE incidents SET status=? WHERE id=?", (status, inc_id))
            _tl(inc_id, actor, "status", f"Status {inc['status']} → {status}.")
    if assignee is not None and assignee != inc["assignee"]:
        db.x("UPDATE incidents SET assignee=? WHERE id=?", (assignee[:80], inc_id))
        _tl(inc_id, actor, "assign", f"Assigned to {assignee[:80] or 'nobody'}.")
    if title:
        db.x("UPDATE incidents SET title=? WHERE id=?", (title[:160], inc_id))
    if note:
        _tl(inc_id, actor, "note", note[:2000])
    db.audit(actor, "incident.updated", inc_id, json.dumps({"status": status, "assignee": assignee, "note": bool(note)}))


def block_ips(inc_id, actor, ips, hours=24):
    inc = db.one("SELECT id FROM incidents WHERE id=?", (inc_id,))
    if not inc:
        raise KeyError(inc_id)
    done = []
    for ip in ips:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        db.x("INSERT OR REPLACE INTO iplists(ip, list, reason, created, expires) VALUES(?,?,?,?,?)",
             (ip, "block", f"Containment for {inc_id}", time.time(), time.time() + hours * 3600 if hours else None))
        done.append(ip)
    if done:
        _tl(inc_id, actor, "action", f"Blocked {', '.join(done)} at the edge for {f'{hours} h' if hours else 'ever'}.")
        db.audit(actor, "incident.contain", inc_id, ", ".join(done))
    return done


def add_events(inc_id, actor, event_ids):
    before = db.one("SELECT COUNT(*) AS n FROM incident_events WHERE incident_id=?", (inc_id,))["n"]
    db.many("INSERT OR IGNORE INTO incident_events(incident_id, event_id) VALUES(?,?)", [(inc_id, e) for e in event_ids])
    n = db.one("SELECT COUNT(*) AS n FROM incident_events WHERE incident_id=?", (inc_id,))["n"] - before
    if n:
        evs = _events(inc_id)
        db.x("UPDATE incidents SET severity=? WHERE id=?", (_max_sev(evs), inc_id))
        _tl(inc_id, actor, "events", f"Linked {n} more event{'s' if n > 1 else ''}.")
    return n
