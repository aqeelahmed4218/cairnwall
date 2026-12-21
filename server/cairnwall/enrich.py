"""Event enrichment: threat classification, OWASP/MITRE mapping, payload decoding and a plain-language
explanation built from the evidence (CRS rule matches + ML fragments). Runs locally - no LLM.
"""

import re

from .ml import features

CATEGORIES = {
    "sqli": {"label": "SQL injection", "owasp": "A03:2021 Injection", "mitre": ("T1190", "Exploit Public-Facing Application"),
             "what": "The request tries to change the meaning of a database query by injecting SQL syntax into an input.",
             "impact": "If the application builds queries from this input, an attacker could read or modify data, bypass login, or in some databases run commands.",
             "fix": "Use parameterised queries / prepared statements in the application; keep the WAF in blocking mode for this app."},
    "xss": {"label": "Cross-site scripting", "owasp": "A03:2021 Injection", "mitre": ("T1189", "Drive-by Compromise"),
            "what": "The request carries HTML or JavaScript intended to run in another user's browser when the page echoes it back.",
            "impact": "Successful XSS lets an attacker act as the victim in the browser: steal session cookies, change account details or phish credentials.",
            "fix": "Encode output by context in the application and send a Content-Security-Policy header."},
    "traversal": {"label": "Path traversal / file inclusion", "owasp": "A01:2021 Broken Access Control", "mitre": ("T1083", "File and Directory Discovery"),
                  "what": "The request tries to escape the web root (../ sequences, absolute paths, php:// or file:// wrappers) to read server files.",
                  "impact": "Could expose configuration files, credentials and source code, or lead to code execution through file inclusion.",
                  "fix": "Resolve file names against an allow-list; never pass user input to filesystem or include() calls."},
    "rfi": {"label": "Remote file inclusion", "owasp": "A03:2021 Injection", "mitre": ("T1190", "Exploit Public-Facing Application"),
            "what": "The request supplies a remote URL where the application expects a local file or template name.",
            "impact": "If included, the attacker's code runs on the server.", "fix": "Disable remote includes and validate file parameters."},
    "cmdi": {"label": "OS command injection", "owasp": "A03:2021 Injection", "mitre": ("T1059", "Command and Scripting Interpreter"),
             "what": "The request appends shell operators (; | && ` $( )) and commands to an input, hoping it reaches a system shell.",
             "impact": "Full remote code execution on the server, the most severe web outcome.",
             "fix": "Never build shell commands from input; use library calls with argument arrays."},
    "ssrf": {"label": "Server-side request forgery", "owasp": "A10:2021 SSRF", "mitre": ("T1190", "Exploit Public-Facing Application"),
             "what": "The request points a URL parameter at internal addresses (cloud metadata, localhost, private ranges) or unusual schemes.",
             "impact": "The server could be tricked into fetching internal resources, such as cloud credentials from 169.254.169.254.",
             "fix": "Allow-list outbound destinations and block link-local / private ranges at the HTTP client."},
    "jndi": {"label": "Log4Shell / JNDI injection", "owasp": "A06:2021 Vulnerable and Outdated Components", "mitre": ("T1190", "Exploit Public-Facing Application"),
             "what": "The request contains a ${jndi:...} lookup aimed at vulnerable Log4j 2 versions (CVE-2021-44228), often obfuscated.",
             "impact": "On an unpatched Java service that logs this value, remote code execution.",
             "fix": "Upgrade Log4j to 2.17.1+ and disable message lookups."},
    "java": {"label": "Java attack", "owasp": "A08:2021 Software and Data Integrity Failures", "mitre": ("T1190", "Exploit Public-Facing Application"),
             "what": "The request contains Java-specific exploitation patterns (deserialisation gadgets, Log4j lookups, class loading).",
             "impact": "Remote code execution on vulnerable Java applications.", "fix": "Patch frameworks and avoid deserialising untrusted data."},
    "ssti": {"label": "Server-side template injection", "owasp": "A03:2021 Injection", "mitre": ("T1059", "Command and Scripting Interpreter"),
             "what": "The request injects template-engine syntax ({{ }}, ${ }, <% %>) to see if the server evaluates it.",
             "impact": "Template injection often escalates to remote code execution.", "fix": "Never render user input as a template."},
    "php": {"label": "PHP injection", "owasp": "A03:2021 Injection", "mitre": ("T1059", "Command and Scripting Interpreter"),
            "what": "The request contains PHP code or PHP-specific function calls.", "impact": "Code execution on PHP applications.",
            "fix": "Patch the application; disable dangerous functions."},
    "scanner": {"label": "Automated scanner", "owasp": "A05:2021 Security Misconfiguration", "mitre": ("T1595", "Active Scanning"),
                "what": "The request's signature matches a known vulnerability scanner or attack tool.",
                "impact": "Reconnaissance. Scanners map weaknesses ahead of a targeted attack.", "fix": "Block the source if it is not an authorised test."},
    "protocol": {"label": "Protocol violation", "owasp": "A05:2021 Security Misconfiguration", "mitre": ("T1190", "Exploit Public-Facing Application"),
                 "what": "The request breaks HTTP rules (malformed headers, odd methods or encodings), often a sign of evasion or tooling.",
                 "impact": "Usually low on its own; it can hide other attacks or desynchronise proxies.", "fix": "Review the matched rule; tune if a legitimate client triggers it."},
    "protocol-attack": {"label": "HTTP protocol attack", "owasp": "A05:2021 Security Misconfiguration", "mitre": ("T1190", "Exploit Public-Facing Application"),
                        "what": "Request smuggling, response splitting or header injection patterns.", "impact": "Cache poisoning, session hijacking or bypass of front-end controls.",
                        "fix": "Keep the WAF blocking; normalise requests at the edge."},
    "generic": {"label": "Generic attack", "owasp": "A03:2021 Injection", "mitre": ("T1190", "Exploit Public-Facing Application"),
                "what": "The request matches generic injection patterns (for example Node.js or unusual code constructs).", "impact": "Depends on the target technology.",
                "fix": "Review the matched rules."},
    "session": {"label": "Session fixation", "owasp": "A07:2021 Identification and Authentication Failures", "mitre": ("T1563", "Remote Service Session Hijacking"),
                "what": "The request tries to set or force a session identifier.", "impact": "Account takeover if the application accepts externally supplied session IDs.",
                "fix": "Regenerate session IDs at login."},
    "custom": {"label": "Custom rule", "owasp": "-", "mitre": ("T1190", "Exploit Public-Facing Application"),
               "what": "A Cairnwall custom rule (approved from a suggestion or written by an administrator) matched.", "impact": "See the rule rationale.", "fix": "-"},
    "blocklist": {"label": "Blocked source", "owasp": "-", "mitre": ("T1595", "Active Scanning"),
                  "what": "The client IP is on the Cairnwall blocklist.", "impact": "-", "fix": "Remove the entry from the blocklist if this is a legitimate client."},
    "anomaly": {"label": "Anomalous request", "owasp": "-", "mitre": ("T1190", "Exploit Public-Facing Application"),
                "what": "The ML model scored this request as unusual but no specific attack family dominated.", "impact": "Unknown.", "fix": "Review and label it."},
}

# CRS v4 rule-file ranges -> category
CRS_RANGES = [
    (911000, 911999, "protocol"), (913000, 913999, "scanner"), (920000, 920999, "protocol"), (921000, 921999, "protocol-attack"),
    (922000, 922999, "protocol"), (930000, 930999, "traversal"), (931000, 931999, "rfi"), (932000, 932999, "cmdi"),
    (933000, 933999, "php"), (934000, 934999, "generic"), (941000, 941999, "xss"), (942000, 942999, "sqli"),
    (943000, 943999, "session"), (944000, 944999, "java"), (9500000, 9500999, "ml"), (1000000, 1199999, "custom"),
]
SCORING_RULES = range(949000, 999999)
SEVERITY_POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
SEV_NAMES = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"]


def rule_category(rule_id):
    for lo, hi, cat in CRS_RANGES:
        if lo <= rule_id <= hi:
            return cat
    return None


def severity_name(v):
    if isinstance(v, int):
        return SEV_NAMES[v] if 0 <= v < len(SEV_NAMES) else str(v)
    return str(v or "").upper()


def classify(rules, ml_class, ml_score, blocked_by):
    """Pick the event category: strongest CRS family wins, ML fills the gap, blocklist/custom are explicit."""
    if blocked_by == "blocklist":
        return "blocklist"
    tally = {}
    for r in rules:
        cat = rule_category(r.get("id", 0))
        if cat and cat != "ml":
            tally[cat] = tally.get(cat, 0) + SEVERITY_POINTS.get(r.get("severity", ""), 1)
    attack = {k: v for k, v in tally.items() if k not in ("protocol", "scanner")}
    if attack:
        return max(attack, key=attack.get)
    if ml_score is not None and ml_score >= 50 and ml_class and ml_class != "benign":
        return ml_class
    if tally:
        return max(tally, key=tally.get)
    return None


def severity(category, crs_score, ml_score, verdict):
    ml_score = ml_score or 0
    if category in ("cmdi", "jndi", "ssti", "sqli", "java", "rfi") and (crs_score >= 10 or ml_score >= 95):
        return "critical"
    if category and (crs_score >= 5 or ml_score >= 90):
        return "high"
    if category and (crs_score > 0 or ml_score >= 60):
        return "medium"
    if crs_score > 0:
        return "low"
    return "info"


def decoded_layers(text):
    return [l for l in features.decode_layers(text)][:5]


def explain(ev, ml_detail=None):
    """Build a structured, plain-language explanation for one event."""
    cat = ev.get("category")
    info = CATEGORIES.get(cat or "", None)
    rules = ev.get("rules") or []
    attack_rules = [r for r in rules if r.get("id", 0) not in SCORING_RULES]
    verdict = ev.get("verdict")
    ml = ev.get("ml_score")
    crs = ev.get("crs_score") or 0
    evidence = []
    for r in attack_rules[:6]:
        evidence.append({"source": "Cairnwall ML rule" if rule_category(r.get("id", 0)) == "ml" else "OWASP CRS" if r.get("id", 0) < 1000000 else "Custom rule",
                         "id": r.get("id"), "text": r.get("msg") or "", "matched": (r.get("data") or "")[:200]})
    frags = (ml_detail or {}).get("fragments", [])
    if frags:
        evidence.append({"source": "ML model", "id": ev.get("ml_version"), "text": f"Fragments that drove the {ml:.0f}/100 score",
                         "matched": " · ".join(f["text"] for f in frags[:4])})

    if not info and not attack_rules and (ml or 0) < 50:
        headline = "No attack indicators"
        summary = "Neither the CRS rules nor the ML model found attack patterns in this request."
    else:
        label = info["label"] if info else "Suspicious request"
        how = []
        if attack_rules:
            how.append(f"{len(attack_rules)} CRS/custom rule{'s' if len(attack_rules) != 1 else ''} matched (anomaly score {crs})")
        if ml is not None:
            how.append(f"the ML model scored it {ml:.0f}/100" + (f" as {CATEGORIES.get(ev.get('ml_class'), {}).get('label', ev.get('ml_class'))}" if ml >= 50 else ""))
        headline = f"{label} {'blocked' if verdict == 'blocked' else 'detected, not blocked' if verdict == 'allowed' else 'detected'}"
        summary = (info["what"] + " " if info else "") + ("Detected because " + " and ".join(how) + "." if how else "")

    agree = None
    if ml is not None:
        crs_hit = crs >= 5
        ml_hit = ml >= 50
        agree = "both" if crs_hit and ml_hit else "crs-only" if crs_hit else "ml-only" if ml_hit else "neither"
    outcome = {
        "blocked": f"Blocked at the edge by {ev.get('blocked_by') or 'the WAF'} with HTTP {ev.get('status') or 403}. The application never received it.",
        "allowed": "Allowed through to the application" + (" even though signals were present. Below the blocking threshold or in detection-only mode." if (crs or (ml or 0) >= 50) else "."),
    }.get(verdict, "Decision pending: waiting for the WAF audit record.")

    recs = []
    if verdict == "allowed" and ((ml or 0) >= 50 or crs > 0):
        recs.append("Review this request. If it is an attack, label it malicious: it becomes training data and may produce a rule suggestion.")
    if verdict == "blocked" and agree == "crs-only" and (ml or 0) < 20:
        recs.append("Only the CRS rules fired and the ML model considers it normal, so this could be a false positive. If the request is legitimate, label it benign to get an exclusion suggestion.")
    if agree == "ml-only" and verdict == "blocked":
        recs.append("Blocked by the ML model alone. Confirm it is malicious (label it) or lower the ML mode to 'assist' if you see false positives.")
    if info and info.get("fix") not in (None, "-"):
        recs.append("Fix at the source: " + info["fix"])
    if ev.get("ip") and cat and cat not in ("blocklist",):
        recs.append(f"Check other activity from {ev['ip']} (Attackers tab) and block the source if it is a persistent attacker.")

    conf = None
    if ml is not None:
        if agree == "both":
            conf = 0.97
        elif agree in ("crs-only", "ml-only"):
            conf = 0.7
        else:
            conf = 0.9
    return {
        "headline": headline, "summary": summary, "technique": info["what"] if info else None,
        "impact": info["impact"] if info else None, "owasp": info["owasp"] if info else None,
        "mitre": {"id": info["mitre"][0], "name": info["mitre"][1]} if info else None,
        "evidence": evidence, "agreement": agree, "outcome": outcome, "recommendations": recs, "confidence": conf,
        "category_label": info["label"] if info else None,
    }


def ua_tool(ua):
    ua = (ua or "").lower()
    for t in ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "wpscan", "dirbuster", "gobuster", "ffuf", "acunetix", "burp",
              "python-requests", "curl", "go-http-client", "wget", "httpclient"):
        if t in ua:
            return t
    return None


def payload_preview(ev):
    """The most interesting part of the request for display: query, or body, or path."""
    uri = ev.get("uri") or ""
    m = re.search(r"\?(.*)$", uri)
    if m:
        return m.group(1)[:300]
    if ev.get("body"):
        return ev["body"][:300]
    return uri[:300]
