"""Waymark: a local assistant that answers plain-English questions from the real event store.

No LLM and no external service: a deterministic parser turns the question into filters and an
intent, runs it against SQLite, and writes the answer from the results. Every answer returns its
interpretation so the analyst can see exactly what was searched.
"""

import json
import re
import time

from . import analytics, db, enrich, learning, posture

WINDOWS = [
    (r"\b(last|past)\s+(15|fifteen)\s+min", 900, "last 15 minutes"), (r"\b(last|past)\s+hour\b|\b1\s*h\b|\blast\s+60\s+min", 3600, "last hour"),
    (r"\btoday\b|\b24\s*h|\blast\s+day\b|\bpast\s+day\b", 86400, "last 24 hours"), (r"\bweek\b|\b7\s*d|\b7\s+days\b", 604800, "last 7 days"),
    (r"\bmonth\b|\b30\s*d|\b30\s+days\b", 2592000, "last 30 days"), (r"\byesterday\b", 172800, "last 48 hours"),
]
CATS = [
    (r"sql|sqli|database injection", "sqli"), (r"xss|cross.?site|script injection", "xss"), (r"travers|lfi|file inclusion|\.\./|path attack", "traversal"),
    (r"command|cmdi|rce|remote code|shell", "cmdi"), (r"ssrf|server.?side request|metadata", "ssrf"), (r"log4|jndi|log4shell", "jndi"),
    (r"template|ssti", "ssti"), (r"scanner|scanning|recon", "scanner"), (r"\bphp\b", "php"), (r"\bjava\b|deserial", "java"), (r"rfi|remote file", "rfi"),
]
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b", re.I)
PATH_RE = re.compile(r"(?<![\w.])(/[\w\-./%]*)")

SUGGESTIONS = [
    "What happened in the last 24 hours?", "Show SQL injection attempts that were not blocked", "Who are the top attackers this week?",
    "Which paths are attacked most?", "Are there likely false positives?", "How is the ML model doing?", "What changed in the configuration today?",
    "How secure are we right now?",
]


def _summary(e):
    from .api import event_summary
    return event_summary(e)


def parse(q):
    ql = q.lower()
    chips, f = [], {}
    win, wlabel = 86400, "last 24 hours"
    for rx, w, lab in WINDOWS:
        if re.search(rx, ql):
            win, wlabel = w, lab
            break
    f["window"] = win
    chips.append(wlabel)
    if re.search(r"not blocked|unblocked|got through|slipped|missed|allowed|let through|bypass", ql):
        f["verdict"] = "allowed"
        chips.append("decision = allowed")
    elif re.search(r"\bblocked\b|stopped|prevented", ql):
        f["verdict"] = "blocked"
        chips.append("decision = blocked")
    for rx, c in CATS:
        if re.search(rx, ql):
            f["category"] = c
            chips.append(f"type = {enrich.CATEGORIES.get(c, {}).get('label', c)}")
            break
    m = IP_RE.search(q)
    if m and ("." in m.group(0) or m.group(0).count(":") >= 2):
        f["ip"] = m.group(0)
        chips.append(f"source = {f['ip']}")
    m = PATH_RE.search(q)
    if m and len(m.group(1)) > 1 and "ip" not in f:
        f["path"] = m.group(1)
        chips.append(f"path starts with {f['path']}")
    m = re.search(r"\brule\s*(\d{6,7})\b", ql)
    if m:
        f["rule"] = int(m.group(1))
        chips.append(f"rule = {f['rule']}")
    intent = "search"
    for rx, name in [(r"what happened|summary|summari[sz]e|brief|overview|status report|anything (bad|unusual)", "briefing"),
                     (r"top attackers|who (is|are) attacking|which ips|worst ips|attacker", "attackers"),
                     (r"most attacked|top paths|which (paths|pages|endpoints)|targeted", "paths"),
                     (r"false positive|\bfps?\b|wrongly blocked|legit\w* .*blocked", "fp"),
                     (r"model|accuracy|machine learning|\bml\b.*(doing|good|perform)", "model"),
                     (r"changed|changes|audit|who did|configuration (change|history)", "changes"),
                     (r"secure|posture|risk|how (safe|protected)|score", "posture"),
                     (r"campaign|coordinated|burst", "campaigns"),
                     (r"how many|count|number of", "count")]:
        if re.search(rx, ql):
            intent = name
            break
    return intent, f, chips


def _where(f):
    w, a = ["ts >= ?", "verdict != 'pending'"], [time.time() - f["window"]]
    if f.get("verdict"):
        w.append("verdict = ?")
        a.append(f["verdict"])
    if f.get("category"):
        w.append("category = ?")
        a.append(f["category"])
    if f.get("ip"):
        w.append("ip = ?")
        a.append(f["ip"])
    if f.get("path"):
        w.append("uri LIKE ?")
        a.append(f["path"] + "%")
    if f.get("rule"):
        w.append("rules LIKE ?")
        a.append(f'%"id": {f["rule"]},%')
    return " AND ".join(w), a


def _link(f):
    q = f.get("ip") or f.get("path") or ""
    flt = "blocked" if f.get("verdict") == "blocked" else "allowed-flagged" if f.get("verdict") == "allowed" else "flagged" if f.get("category") else "all"
    return "#/live?" + "&".join(x for x in [f"f={flt}" if flt != "all" else "", f"q={q}" if q else ""] if x)


def ask(q):
    q = (q or "").strip()[:500]
    if not q:
        return {"answer": "Ask me about the traffic Cairnwall has seen. For example: " + "; ".join(SUGGESTIONS[:3]) + ".", "suggestions": SUGGESTIONS}
    intent, f, chips = parse(q)
    out = {"question": q, "intent": intent, "interpreted": chips, "rows": [], "table": None, "link": None, "confidence": None}

    if intent == "briefing":
        out.update(briefing(f["window"]))
        return out
    if intent == "attackers":
        at = analytics.attackers(window=f["window"])[:10]
        out["answer"] = (f"{len(at)} source{'s' if len(at) != 1 else ''} attacked in the {chips[0]}." + (f" The highest risk is {at[0]['ip']} (risk {at[0]['risk']}/100: {at[0]['events']} attack requests, "
                         f"{at[0]['allowed']} got through{', tools: ' + ', '.join(at[0]['tools']) if at[0]['tools'] else ''})." if at else ""))
        out["table"] = {"head": ["IP", "Risk", "Attacks", "Got through", "Types", "Tools"],
                        "rows": [[a["ip"], a["risk"], a["events"], a["allowed"], ", ".join(c["label"] for c in a["categories"][:3]), ", ".join(a["tools"]) or "-"] for a in at]}
        out["link"] = "#/live?tab=attackers"
        return out
    if intent == "paths":
        t = analytics.traffic(window=f["window"])
        paths = sorted([p for p in t["paths"] if p["attacks"]], key=lambda p: -p["attacks"])[:10]
        out["answer"] = (f"The most attacked path in the {chips[0]} is {paths[0]['path']} with {paths[0]['attacks']} attack requests ({paths[0]['blocked']} blocked)."
                         if paths else f"No attacks on any path in the {chips[0]}.")
        out["table"] = {"head": ["Path", "Attacks", "Blocked", "All requests"], "rows": [[p["path"], p["attacks"], p["blocked"], p["requests"]] for p in paths]}
        out["link"] = "#/traffic"
        return out
    if intent == "fp":
        t0 = time.time() - f["window"]
        labelled = db.q("SELECT * FROM events WHERE label='benign' AND verdict='blocked' AND ts >= ? ORDER BY ts DESC LIMIT 50", (t0,))
        cands = db.q("SELECT * FROM events WHERE verdict='blocked' AND label IS NULL AND blocked_by='crs' AND (ml_score IS NULL OR ml_score < 20) AND ts >= ? ORDER BY ts DESC LIMIT 50", (t0,))
        out["answer"] = (f"{len(labelled)} blocked request{'s' if len(labelled) != 1 else ''} in the {chips[0]} were labelled legitimate (confirmed false positives). "
                         f"{len(cands)} more were blocked by CRS alone while the ML model scored them as normal (< 20/100). These are the likeliest unconfirmed false positives. "
                         "Open each one and label it: a benign label generates a narrowly scoped exclusion for review.")
        out["rows"] = [_summary(e) for e in (labelled + cands)[:25]]
        out["confidence"] = "CRS-only blocks with a low ML score are only candidates: many are still real attacks."
        out["link"] = "#/live?f=blocked"
        return out
    if intent == "model":
        row = db.one("SELECT * FROM models WHERE status='active'") or {}
        m = json.loads(row.get("metrics") or "{}")
        b = (m.get("benchmark") or {}).get("thresholds", {}).get("90", {})
        cands = db.q("SELECT version, info FROM models WHERE status='candidate'")
        labels = db.one("SELECT SUM(label IS NOT NULL AND label_by NOT LIKE 'auto:%') AS n FROM events")["n"] or 0
        out["answer"] = (f"The active model is {row.get('version', 'not loaded')}. On the independent benchmark at the operating threshold of 90 it detects "
                         f"{b.get('recall', 0) * 100:.1f}% of attacks with a {b.get('fpr', 0) * 100:.1f}% false-positive rate. It has {labels} analyst labels to learn from. "
                         + (f"{len(cands)} candidate model{'s are' if len(cands) != 1 else ' is'} waiting for review." if cands else "No candidate models are waiting.")
                         + f" Training status: {learning.status['state']}.")
        out["link"] = "#/learning"
        return out
    if intent == "changes":
        rows = db.q("SELECT * FROM audit WHERE ts >= ? ORDER BY ts DESC LIMIT 25", (time.time() - f["window"],))
        out["answer"] = f"{len(rows)} configuration or review action{'s' if len(rows) != 1 else ''} in the {chips[0]}." + (f" The latest: {rows[0]['action']} by {rows[0]['actor']}." if rows else "")
        out["table"] = {"head": ["When", "Who", "Action", "Target"], "rows": [[time.strftime("%Y-%m-%d %H:%M", time.localtime(r["ts"])), r["actor"], r["action"], r["target"] or ""] for r in rows]}
        out["link"] = "#/engine?tab=audit"
        return out
    if intent == "posture":
        p = posture.compute()
        weak = sorted([x for x in p["factors"] if x["score"] < x["max"]], key=lambda x: x["score"] / x["max"])[:3]
        out["answer"] = (f"Posture score {p['score']}/100 ({p['grade']}). "
                         + ("To improve it: " + " ".join(f"{w['name']} ({w['score']}/{w['max']}): {w['advice']}" for w in weak) if weak else "Every factor is at its maximum."))
        out["link"] = "#/posture"
        return out
    if intent == "campaigns":
        cs = [c for c in analytics.campaigns(window=f["window"])][:10]
        out["answer"] = f"{len(cs)} campaign{'s' if len(cs) != 1 else ''} detected in the {chips[0]}." + (f" Most recent: {cs[0]['summary']}" if cs else "")
        out["table"] = {"head": ["Source", "Requests", "Blocked", "Types"], "rows": [[c["ip"], c["events"], c["blocked"], ", ".join(c["categories"])] for c in cs]}
        out["link"] = "#/incidents"
        return out

    w, a = _where(f)
    n = db.one(f"SELECT COUNT(*) AS n, SUM(verdict='blocked') AS b, COUNT(DISTINCT ip) AS ips FROM events WHERE {w}", tuple(a))
    rows = db.q(f"SELECT * FROM events WHERE {w} AND (category IS NOT NULL OR ? = 1) ORDER BY ts DESC LIMIT 25", (*a, 1 if (f.get("ip") or f.get("path") or f.get("rule")) else 0))
    total = n["n"] or 0
    what = enrich.CATEGORIES.get(f.get("category"), {}).get("label", "matching") + " requests" if f.get("category") else ("requests" if (f.get("ip") or f.get("path")) else "matching requests")
    if f.get("category") or f.get("verdict") or f.get("ip") or f.get("path") or f.get("rule"):
        out["answer"] = (f"{total} {what} in the {chips[0]}" + (f" from {n['ips']} source{'s' if n['ips'] != 1 else ''}" if total else "") +
                         (f": {n['b'] or 0} blocked, {total - (n['b'] or 0)} allowed." if total and not f.get("verdict") else "."))
        if f.get("verdict") == "allowed" and total and f.get("category"):
            out["answer"] += " These reached the application. Open each one, check whether it is a real attack and label it so the model learns. A malicious label produces a rule suggestion."
        if total == 0:
            out["answer"] += " That is a confirmed absence in the recorded data, not a guarantee that nothing happened outside it."
    else:
        out["answer"] = ("I could not find a specific topic in that question, so here are the most recent attacks. Try a question like: "
                         + "; ".join(SUGGESTIONS[:4]) + ".")
        rows = db.q("SELECT * FROM events WHERE category IS NOT NULL ORDER BY ts DESC LIMIT 15")
    out["rows"] = [_summary(e) for e in rows]
    out["link"] = _link(f)
    return out


def briefing(window=86400):
    o = analytics.overview(window=window)
    cs = analytics.campaigns(window=window)
    an = analytics.anomalies(window=min(window, 21600))
    at = analytics.attackers(window=window)[:3]
    pend = db.one("SELECT COUNT(*) AS n FROM suggestions WHERE status='pending'")["n"]
    cands = db.one("SELECT COUNT(*) AS n FROM models WHERE status='candidate'")["n"]
    lab = db.one("SELECT COUNT(*) AS n FROM events WHERE category IS NOT NULL AND verdict='allowed' AND label IS NULL AND ts >= ?", (time.time() - window,))["n"]
    label = {3600: "last hour", 86400: "last 24 hours", 604800: "last 7 days"}.get(window, "selected period")
    paras = [f"In the {label} Cairnwall inspected {o['requests']} requests from {o['unique_ips']} sources and blocked {o['blocked']} "
             f"({(o['blocked'] / o['requests'] * 100) if o['requests'] else 0:.1f}%)."]
    if o["categories"]:
        paras.append("Attack mix: " + ", ".join(f"{c['label']} {c['count']}" for c in o["categories"][:5]) + ".")
    ag = o["agreement"]
    if ag["both"] + ag["crs-only"] + ag["ml-only"]:
        paras.append(f"The rule engine and the ML model agreed on {ag['both']} detections. CRS alone caught {ag['crs-only']} and the ML model alone caught {ag['ml-only']}.")
    if at:
        paras.append("Most active attacker" + (f"s: " if len(at) > 1 else ": ") + "; ".join(f"{a['ip']} ({a['events']} attacks, risk {a['risk']})" for a in at) + ".")
    if cs:
        paras.append(f"{len(cs)} campaign{'s' if len(cs) != 1 else ''} detected; the latest: {cs[0]['summary']}")
    if an:
        paras.append(f"{len(an)} traffic anomal{'ies' if len(an) != 1 else 'y'}: {an[0]['text']}")
    todo = []
    if o["flagged_allowed"]:
        todo.append(f"{lab} flagged request{'s' if lab != 1 else ''} reached the application without a label")
    if pend:
        todo.append(f"{pend} rule suggestion{'s' if pend != 1 else ''} to review")
    if cands:
        todo.append(f"{cands} candidate model{'s' if cands != 1 else ''} to review")
    paras.append(("Needs your attention: " + "; ".join(todo) + ".") if todo else "Nothing is waiting for your review.")
    return {"answer": "\n\n".join(paras), "interpreted": [label, "briefing"], "link": "#/overview", "rows": [], "table": None}
