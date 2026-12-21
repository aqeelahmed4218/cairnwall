"""Security posture: a score computed only from the real configuration, model quality and recorded traffic,
plus an honest OWASP Top 10 (2021) coverage map for what a WAF can and cannot do."""

import json
import time

from . import db, enrich

# Which protection each OWASP Top 10 2021 risk gets from this deployment.
OWASP = [
    ("A01:2021", "Broken Access Control", "partial", ["traversal"], "CRS 930 (path traversal/LFI) + ML traversal class block file-access attacks. Authorisation flaws inside the application are invisible to a WAF; use the Rule Builder for path or IP restrictions."),
    ("A02:2021", "Cryptographic Failures", "none", [], "Not a WAF function. Caddy serves TLS at the edge, but weak storage or transmission inside the application is not covered."),
    ("A03:2021", "Injection", "full", ["sqli", "xss", "cmdi", "ssti", "php", "rfi", "generic"], "CRS 932-934, 941, 942 (SQLi, XSS, command, PHP, template and generic injection) plus four ML attack classes."),
    ("A04:2021", "Insecure Design", "none", [], "Design flaws need threat modelling and secure design. A WAF cannot detect them."),
    ("A05:2021", "Security Misconfiguration", "partial", ["scanner", "protocol", "protocol-attack"], "CRS 913 (scanners) and 920/921 (protocol enforcement, smuggling). Server misconfiguration itself is not fixed by a WAF."),
    ("A06:2021", "Vulnerable and Outdated Components", "partial", ["jndi", "java"], "Virtual patching for known exploits: CRS 944 and the ML JNDI class (Log4Shell). Patching remains necessary."),
    ("A07:2021", "Identification and Authentication Failures", "partial", ["session"], "CRS 943 (session fixation). Credential stuffing and brute force need rate limiting, which this deployment does not configure."),
    ("A08:2021", "Software and Data Integrity Failures", "partial", ["java"], "CRS 944 catches Java deserialisation payloads. Supply-chain integrity is out of scope."),
    ("A09:2021", "Security Logging and Monitoring Failures", "full", [], "Every request is logged with its decision; events are explained, labelled, reported and audited by Cairnwall itself."),
    ("A10:2021", "Server-Side Request Forgery", "partial", ["ssrf"], "ML SSRF class plus CRS generic rules (934). Outbound egress filtering on the server is still recommended."),
]


def _factor(name, score, mx, detail, advice, link):
    return {"name": name, "score": round(max(0, min(mx, score))), "max": mx, "detail": detail, "advice": advice, "link": link}


def compute(window=86400):
    s = db.settings()
    now = time.time()
    t0 = now - window
    f = []
    mode = s["engine_mode"]
    f.append(_factor("Enforcement", {"On": 20, "DetectionOnly": 5}.get(mode, 0), 20, f"Coraza rule engine is {mode}.",
                     "Keep the engine On so attacks are blocked, not only logged." if mode != "On" else "Blocking is on.", "#/engine"))
    th, pl = int(s["inbound_threshold"]), int(s["paranoia"])
    f.append(_factor("CRS strictness", 10 if th <= 5 else 6 if th <= 10 else 2, 10, f"Paranoia level {pl}, inbound anomaly threshold {th}.",
                     "A threshold of 5 blocks on one critical match. Higher thresholds let single-rule attacks through." if th > 5 else "Threshold is at the recommended value.", "#/engine"))
    f.append(_factor("ML layer", {"block": 15, "assist": 12, "monitor": 5}.get(s["ml_mode"], 0), 15, f"ML mode {s['ml_mode']} at {s['ml_threshold']}.",
                     "In local tests the ML layer caught attacks the CRS rules missed. Use block or assist." if s["ml_mode"] in ("off", "monitor") else "ML contributes to blocking decisions.", "#/engine"))
    row = db.one("SELECT metrics FROM models WHERE status='active'")
    b = (json.loads(row["metrics"] or "{}").get("benchmark") or {}).get("thresholds", {}).get("90", {}) if row else {}
    rec, fpr = b.get("recall", 0), b.get("fpr", 1)
    f.append(_factor("Model quality", 10 * rec - 100 * max(0, fpr - 0.01), 10, f"Benchmark detection {rec * 100:.0f}%, false positives {fpr * 100:.1f}%.",
                     "Retrain with more analyst labels and promote only candidates that pass the gate." if rec < 0.95 or fpr > 0.02 else "Model performs well on the benchmark.", "#/learning"))
    through = db.one("SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND verdict='allowed' AND category IS NOT NULL AND label IS NULL", (t0,))["n"]
    f.append(_factor("Attacks reaching the app", 15 if through == 0 else 10 if through <= 5 else 5 if through <= 20 else 0, 15,
                     f"{through} flagged request{'s' if through != 1 else ''} reached the application unreviewed in 24 h.",
                     "Review them in the Live Monitor and label them. Malicious labels produce rule suggestions." if through else "No unreviewed attacks got through.", "#/live?f=unlabelled"))
    pend = db.one("SELECT COUNT(*) AS n FROM suggestions WHERE status='pending'")["n"] + db.one("SELECT COUNT(*) AS n FROM models WHERE status='candidate'")["n"]
    f.append(_factor("Review backlog", 10 if pend == 0 else 6 if pend <= 5 else 2, 10, f"{pend} suggestion{'s' if pend != 1 else ''} or candidate model{'s' if pend != 1 else ''} waiting.",
                     "Approve or reject pending suggestions and candidate models." if pend else "Nothing is waiting.", "#/learning"))
    from . import system
    h = system.health()
    f.append(_factor("Pipeline health", {"good": 10, "warning": 5}.get(h["status"], 0), 10, f"System health is {h['status']}.",
                     "Fix the components flagged on System Health." if h["status"] != "good" else "All components healthy.", "#/health"))
    labels = db.one("SELECT COUNT(*) AS n FROM events WHERE label IS NOT NULL AND label_by NOT LIKE 'auto:%'")["n"]
    f.append(_factor("Analyst feedback", 10 if labels >= 20 else 6 if labels >= 5 else 3 if labels else 0, 10, f"{labels} analyst label{'s' if labels != 1 else ''} recorded.",
                     "Label real traffic: the model started from synthetic data and learns your traffic only from labels." if labels < 20 else "Healthy amount of feedback.", "#/live"))
    score = sum(x["score"] for x in f)
    grade = "Strong" if score >= 85 else "Good" if score >= 70 else "Fair" if score >= 50 else "Weak"
    return {"score": score, "grade": grade, "factors": f, "time": now}


def owasp(window=604800):
    t0 = time.time() - window
    counts = {}
    for r in db.q("SELECT category, verdict, COUNT(*) AS n FROM events WHERE ts >= ? AND category IS NOT NULL GROUP BY category, verdict", (t0,)):
        c = counts.setdefault(r["category"], {"blocked": 0, "allowed": 0})
        c["blocked" if r["verdict"] == "blocked" else "allowed"] += r["n"]
    out = []
    for oid, name, level, cats, how in OWASP:
        bl = sum(counts.get(c, {}).get("blocked", 0) for c in cats)
        al = sum(counts.get(c, {}).get("allowed", 0) for c in cats)
        out.append({"id": oid, "name": name, "coverage": level, "how": how, "categories": [enrich.CATEGORIES.get(c, {}).get("label", c) for c in cats],
                    "blocked": bl, "allowed": al})
    threats = []
    for k, v in sorted(counts.items(), key=lambda x: -(x[1]["blocked"] + x[1]["allowed"])):
        info = enrich.CATEGORIES.get(k, {})
        threats.append({"key": k, "label": info.get("label", k), "owasp": info.get("owasp", "-"), "mitre": (info.get("mitre") or ("-", "-"))[0],
                        "blocked": v["blocked"], "allowed": v["allowed"]})
    return {"window": window, "owasp": out, "threats": threats}
