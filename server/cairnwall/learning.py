"""The supervised learning loop.

    traffic -> CRS + ML decisions -> analyst labels (and strong-CRS weak labels, malicious only)
            -> candidate model retrained -> evaluation gate (must not get worse) -> human promotes
            -> missed attacks become rule suggestions -> backtested -> human approves -> deployed to Coraza

Nothing here changes enforcement on its own unless `auto_promote` is switched on by an administrator.
"""

import json
import random
import re
import shutil
import subprocess
import sys
import threading
import time
import zlib
from urllib.parse import parse_qsl, urlsplit

from . import config, db
from .ml import corpus, features, train
from .ml.model import CLASSES, Model

_lock = threading.RLock()
_model = None
_version = None
status = {"state": "idle", "progress": 0.0, "message": "", "started": None}


# --------------------------------------------------------------------------- model registry
def active_version():
    return _version


def score(method, uri, headers, body):
    m = _model
    if m is None:
        return None
    return m.predict(method, uri, headers, body)


def explain(method, uri, headers, body):
    m = _model
    return m.explain(method, uri, headers, body) if m else None


def _activate(version, path):
    global _model, _version
    m = Model.load(path)
    with _lock:
        _model, _version = m, version


def init():
    """Load the active model, or register the shipped seed model, or train one in the background."""
    config.ensure_dirs()
    row = db.one("SELECT * FROM models WHERE status='active' ORDER BY created DESC LIMIT 1")
    if row:
        try:
            _activate(row["version"], row["path"])
            return
        except OSError:
            db.x("UPDATE models SET status='retired', note='file missing' WHERE version=?", (row["version"],))
    if config.SEED_MODEL.exists():
        dst = config.MODELS_DIR / "seed-1.json"
        shutil.copyfile(config.SEED_MODEL, dst)
        meta = Model.load(dst).meta
        db.x("INSERT OR REPLACE INTO models(version, created, status, path, metrics, info, decided_by, decided_ts) VALUES(?,?,?,?,?,?,?,?)",
             ("seed-1", meta.get("trained", time.time()), "active", str(dst), json.dumps(meta.get("metrics", {})),
              json.dumps({"source": "synthetic corpus (bootstrap)", "samples": meta.get("samples")}), "system", time.time()))
        _activate("seed-1", dst)
        return
    threading.Thread(target=_bootstrap_train, daemon=True).start()


def _bootstrap_train():
    _set_status("training", 0, "No model found: training the seed model from the synthetic corpus…")
    model, metrics = train.bootstrap(progress=lambda f: _set_status("training", f), log=lambda *_: None)
    path = config.MODELS_DIR / "seed-1.json"
    model.meta.update({"version": "seed-1", "metrics": metrics})
    model.save(path)
    db.x("INSERT OR REPLACE INTO models(version, created, status, path, metrics, info, decided_by, decided_ts) VALUES(?,?,?,?,?,?,?,?)",
         ("seed-1", time.time(), "active", str(path), json.dumps(metrics), json.dumps({"source": "synthetic corpus (bootstrap)"}), "system", time.time()))
    _activate("seed-1", path)
    _set_status("idle", 1, "Seed model ready.")


def _set_status(state, progress=None, message=None):
    status["state"] = state
    if progress is not None:
        status["progress"] = round(progress, 3)
    if message is not None:
        status["message"] = message
    if state == "training" and status.get("started") is None:
        status["started"] = time.time()
    if state != "training":
        status["started"] = None


# --------------------------------------------------------------------------- labels
def _holdout(ev_id):
    """Deterministically keep ~20% of analyst labels out of training to measure real-world accuracy."""
    return zlib.crc32(ev_id.encode()) % 5 == 0


def labelled_events():
    return db.q("SELECT id, ip, method, uri, headers, body, label, label_category, label_by, category, ml_class FROM events WHERE label IS NOT NULL")


def _to_item(e):
    try:
        h = json.loads(e["headers"] or "{}")
    except ValueError:
        h = {}
    h = {k.lower(): (v[0] if isinstance(v, list) and v else v) for k, v in h.items()}
    if e["label"] == "benign":
        lab = "benign"
    else:
        c = e["label_category"] or e["category"] or e["ml_class"]
        lab = c if c in CLASSES and c != "benign" else {"java": "jndi", "rfi": "traversal", "php": "cmdi"}.get(c, "sqli")
    return (e["method"] or "GET", e["uri"] or "/", h, e["body"] or "", lab)


def label_event(ev_id, label, category=None, actor="analyst", note=""):
    if label not in ("malicious", "benign", None):
        raise ValueError("label must be malicious, benign or null")
    db.x("UPDATE events SET label=?, label_category=?, label_by=?, label_ts=? WHERE id=?",
         (label, category, actor if label else None, time.time() if label else None, ev_id))
    db.audit(actor, "event.label", ev_id, {"label": label, "category": category, "note": note})
    ev = db.one("SELECT * FROM events WHERE id=?", (ev_id,))
    if ev and label:
        try:
            suggest_from_label(ev, actor)
        except Exception as e:  # suggestions are best-effort
            db.meta_set("last_suggest_error", str(e))
    s = db.settings()
    since = db.meta_get("labels_at_last_train", 0)
    n = db.one("SELECT COUNT(*) AS n FROM events WHERE label IS NOT NULL AND label_by NOT LIKE 'auto:%'")["n"]
    if s.get("auto_retrain_after") and n - since >= int(s["auto_retrain_after"]) and status["state"] != "training":
        start_retrain("system (auto: new labels)")
    return ev


# --------------------------------------------------------------------------- retraining
def start_retrain(actor):
    if status["state"] == "training":
        raise RuntimeError("A training run is already in progress.")
    _set_status("training", 0, "Collecting labelled data…")
    threading.Thread(target=_retrain, args=(actor,), daemon=True).start()


def _retrain(actor):
    try:
        evs = labelled_events()
        analyst = [e for e in evs if not (e["label_by"] or "").startswith("auto:")]
        weak = [e for e in evs if (e["label_by"] or "").startswith("auto:")]
        train_rows, held = [], []
        for e in analyst:
            item = _to_item(e)
            (held if _holdout(e["id"]) else train_rows).append(item)
        # Cap weak labels per source IP so one noisy attacker cannot dominate the training data.
        per_ip, capped = {}, []
        for e in weak:
            per_ip[e["ip"]] = per_ip.get(e["ip"], 0) + 1
            if per_ip[e["ip"]] <= 25:
                capped.append(_to_item(e))
        _set_status("training", 0.02, f"Training on synthetic corpus + {len(train_rows)} analyst labels + {len(capped)} weak CRS labels…")
        version = time.strftime("v%Y%m%d-%H%M%S")
        path = config.MODELS_DIR / f"{version}.json"
        metrics_path = config.MODELS_DIR / f"{version}.metrics.json"
        job_path = config.MODELS_DIR / f"{version}.job.json"
        job = {"train": [list(i) + [3.0] for i in train_rows] + [list(i) + [1.0] for i in capped],
               "holdout": [list(i) for i in held], "out": str(path), "metrics_out": str(metrics_path)}
        job_path.write_text(json.dumps(job), encoding="utf-8")
        # Separate process: pure-Python training would otherwise hold the GIL and slow inline scoring.
        proc = subprocess.Popen([sys.executable, "-m", "server.cairnwall.ml.train_job", str(job_path)], cwd=str(config.ROOT),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for line in proc.stdout:
            if line.startswith("PROGRESS"):
                _set_status("training", 0.05 + float(line.split()[1]) * 0.85)
        err = proc.stderr.read()
        if proc.wait() != 0:
            raise RuntimeError(err.strip().splitlines()[-1] if err.strip() else f"worker exited {proc.returncode}")
        job_path.unlink(missing_ok=True)
        _set_status("training", 0.92, "Evaluating against the current model…")
        model = Model.load(path)
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        metrics_path.unlink(missing_ok=True)
        cur = _model
        baseline = {"benchmark": train.evaluate(cur, train.bench_items()) if cur else None,
                    "analyst_holdout": train.evaluate(cur, held) if (cur and held) else None}
        gate = _gate(metrics, baseline, db.settings()["ml_threshold"])
        model.meta.update({"version": version, "metrics": metrics})
        model.save(path)
        info = {"trained_by": actor, "analyst_labels": len(train_rows), "analyst_holdout": len(held), "weak_labels": len(capped),
                "baseline_version": _version, "baseline": baseline, "gate": gate}
        db.x("INSERT INTO models(version, created, status, path, metrics, info) VALUES(?,?,?,?,?,?)",
             (version, time.time(), "candidate", str(path), json.dumps(metrics), json.dumps(info)))
        db.meta_set("labels_at_last_train", len(analyst))
        db.audit(actor, "model.trained", version, {"gate": gate["passed"]})
        if gate["passed"] and db.settings().get("auto_promote"):
            promote(version, "system (auto-promote)")
        _set_status("idle", 1, f"Candidate {version} ready. Evaluation gate {'passed' if gate['passed'] else 'FAILED'}.")
    except Exception as e:
        _set_status("error", 0, f"Training failed: {type(e).__name__}: {e}")


def _gate(m, base, threshold):
    """A candidate may not be worse than the current model on the independent benchmark or on held-out analyst labels."""
    t = str(90 if int(threshold) >= 70 else 50)
    checks = []

    def at(x, key):
        return (x or {}).get("thresholds", {}).get(t, {}).get(key)

    nb, ob = m.get("benchmark"), base.get("benchmark")
    if nb and ob:
        checks.append({"check": "Benchmark recall not lower (−1 pt tolerance)", "candidate": at(nb, "recall"), "current": at(ob, "recall"),
                       "ok": at(nb, "recall") >= at(ob, "recall") - 0.01})
        checks.append({"check": "Benchmark false-positive rate not higher (+1 pt tolerance)", "candidate": at(nb, "fpr"), "current": at(ob, "fpr"),
                       "ok": at(nb, "fpr") <= at(ob, "fpr") + 0.01})
    na, oa = m.get("analyst_holdout"), base.get("analyst_holdout")
    if na and oa:
        acc = lambda x: (at(x, "tp") + at(x, "tn")) / max(1, x["n"])
        checks.append({"check": "Accuracy on held-out analyst labels not lower", "candidate": round(acc(na), 4), "current": round(acc(oa), 4),
                       "ok": acc(na) >= acc(oa) - 1e-9})
    sh = m.get("synthetic_holdout")
    if sh:
        checks.append({"check": "Synthetic holdout false-positive rate ≤ 1%", "candidate": at(sh, "fpr"), "current": None, "ok": at(sh, "fpr") <= 0.01})
    return {"passed": all(c["ok"] for c in checks) and bool(checks), "checks": checks, "threshold": int(t)}


def promote(version, actor):
    row = db.one("SELECT * FROM models WHERE version=?", (version,))
    if not row:
        raise KeyError(version)
    _activate(version, row["path"])
    db.x("UPDATE models SET status='retired' WHERE status='active'")
    db.x("UPDATE models SET status='active', decided_by=?, decided_ts=? WHERE version=?", (actor, time.time(), version))
    db.audit(actor, "model.promoted", version)


def reject(version, actor, note=""):
    db.x("UPDATE models SET status='rejected', decided_by=?, decided_ts=?, note=? WHERE version=? AND status='candidate'",
         (actor, time.time(), note, version))
    db.audit(actor, "model.rejected", version, note)


# --------------------------------------------------------------------------- suggestions
_benign_cache = None


def _benign_texts():
    """Normalised benign texts the backtest checks a proposed rule against."""
    global _benign_cache
    if _benign_cache is None:
        r = random.Random(99)
        items = [corpus.benign(r) for _ in range(4000)]
        items += [(m, u, h, b) for m, u, h, b, l in train.bench_items() if l == "benign"]
        _benign_cache = [features.normalize(features.request_parts(m, u, h, b)["payload"])[0] for m, u, h, b in items]
    out = list(_benign_cache)
    for e in db.q("SELECT method, uri, headers, body FROM events WHERE label='benign' ORDER BY label_ts DESC LIMIT 2000"):
        try:
            h = json.loads(e["headers"] or "{}")
        except ValueError:
            h = {}
        out.append(features.normalize(features.request_parts(e["method"], e["uri"], h, e["body"] or "")["payload"])[0])
    return out


def _frag_regex(frag):
    """Turn an ML fragment (digits normalised to 0) into a SecLang-safe RE2 pattern."""
    parts = []
    for ch in frag:
        if ch == "0":
            parts.append(r"\d+")
        elif ch == " ":
            parts.append(r"\s*")
        elif ch.isalnum() or ch == "_":
            parts.append(ch)
        else:
            parts.append("\\" + ch if ch in r".^$*+?()[]{}|\/-" else ch)
    pat = "".join(parts)
    pat = re.sub(r"(\\d\+)+", r"\\d+", pat)
    pat = re.sub(r"(\\s\*)+", r"\\s*", pat)
    return pat


def _next_id(base):
    r = db.one("SELECT MAX(id) AS m FROM custom_rules WHERE id >= ? AND id < ?", (base, base + 100000))
    s = db.one("SELECT COUNT(*) AS n FROM suggestions")["n"]
    return max((r["m"] or base) + 1, base + s + 1)


def suggest_from_label(ev, actor):
    rules = json.loads(ev["rules"] or "[]")
    if ev["label"] == "malicious" and ev["verdict"] == "allowed":
        _suggest_rule(ev)
    elif ev["label"] == "benign" and ev["verdict"] == "blocked" and "crs" in (ev["blocked_by"] or ""):
        _suggest_exclusion(ev, rules)


def _value_texts(uri, headers, body):
    """Normalised attacker-controlled values (parameters, body, cookies, UA/referer), excluding the path,
    so a learned rule targets the payload rather than the endpoint."""
    sp = urlsplit(uri or "/")
    vals = [v for _, v in parse_qsl(sp.query, keep_blank_values=True)] + [k for k, _ in parse_qsl(sp.query)]
    if body:
        vals.append(body)
    hl = {k.lower(): v for k, v in (headers or {}).items()}
    vals += [p.split("=", 1)[-1] for p in str(hl.get("cookie", "")).split(";")]
    vals += [str(hl.get("user-agent", "")), str(hl.get("referer", ""))]
    return [features._DIGITS.sub("0", features.normalize(v)[0]) for v in vals if v]


def _within_values(frag, values):
    """Find the fragment (minus any `param=` prefix, trimmed up to 4 chars each side) inside an attacker-controlled
    value, then widen it to whole whitespace-delimited tokens ("/bin" -> "/bin/bash") so the rule is specific."""
    frag = re.sub(r"^[\w\-.\[\]]*=", "", frag.strip())
    for cut in range(0, 5):
        for left in range(0, cut + 1):
            t = frag[left:len(frag) - (cut - left)].strip()
            for v in values:
                i = v.find(t) if len(t) >= 4 else -1
                if i >= 0:
                    a, b = i, i + len(t)
                    while a > 0 and not v[a - 1].isspace():
                        a -= 1
                    while b < len(v) and not v[b].isspace():
                        b += 1
                    if b - a > 60:                       # one long token (e.g. JSON): widen to word edges only
                        a, b = i, i + len(t)
                        while a > 0 and v[a - 1].isalnum():
                            a -= 1
                        while b < len(v) and v[b].isalnum():
                            b += 1
                    return v[a:b].strip()
    return None


def _suggest_rule(ev):
    try:
        h = json.loads(ev["headers"] or "{}")
    except ValueError:
        h = {}
    detail = explain(ev["method"], ev["uri"], h, ev["body"] or "")
    if not detail:
        return
    benign = _benign_texts()
    mal = []
    for e in db.q("SELECT method, uri, headers, body FROM events WHERE label='malicious' ORDER BY label_ts DESC LIMIT 2000"):
        try:
            hh = json.loads(e["headers"] or "{}")
        except ValueError:
            hh = {}
        mal.append(features.normalize(features.request_parts(e["method"], e["uri"], hh, e["body"] or "")["payload"])[0])
    values = _value_texts(ev["uri"], h, ev["body"] or "")
    for frag in detail["fragments"]:
        text = _within_values(frag["text"].strip(), values)
        if not text or len(text) < 4 or '"' in text or "\\" in text or not re.search(r"[^\w\s]", text) and len(text) < 8:
            continue
        pat = _frag_regex(text)
        try:
            rx = re.compile(pat)
        except re.error:
            continue
        fp = [t for t in benign if rx.search(features._DIGITS.sub("0", t)) or rx.search(t)]
        if fp:
            continue
        tp = sum(1 for t in mal if rx.search(t))
        rid = _next_id(1100000)
        cat = ev["label_category"] or ev["category"] or "custom"
        rule = (f'SecRule ARGS|ARGS_NAMES|REQUEST_URI|REQUEST_BODY|REQUEST_COOKIES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@rx {pat}" '
                f'"id:{rid},phase:2,block,t:none,t:urlDecodeUni,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase,t:replaceComments,t:compressWhitespace,'
                f"msg:'Cairnwall learned rule ({cat})',logdata:'Matched %{{MATCHED_VAR_NAME}}',tag:'cairnwall-learned',severity:'CRITICAL',"
                f"setvar:'tx.inbound_anomaly_score_pl1=+%{{tx.critical_anomaly_score}}'\"")
        sid = f"SUG-{int(time.time() * 1000) % 10**10}"
        db.x("INSERT INTO suggestions(id, created, kind, status, title, rationale, rule, evidence, backtest) VALUES(?,?,?,?,?,?,?,?,?)",
             (sid, time.time(), "rule", "pending", f"Block pattern “{text[:40]}” ({cat})",
              f"An analyst confirmed event {ev['id']} as malicious but it was allowed (CRS score {ev['crs_score']}, ML {ev['ml_score']}). "
              f"The ML model attributes the detection to this fragment. It never appears in {len(benign)} known-benign requests.",
              rule, json.dumps({"event": ev["id"], "fragment": text, "pattern": pat}),
              json.dumps({"benign_checked": len(benign), "benign_matches": 0, "malicious_checked": len(mal), "malicious_matches": tp})))
        return sid
    return None


_TARGET = re.compile(r"(?:within|found within) ((?:ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_HEADERS|REQUEST_BODY|XML|JSON)[:\w\-.\[\]]*)")


def _suggest_exclusion(ev, rules):
    path = (ev["uri"] or "/").split("?")[0]
    attack = [r for r in rules if 911000 <= r["id"] < 949000]
    if not attack:
        return None
    lines, targets = [], []
    rid = _next_id(1000000)
    for r in attack[:6]:
        m = _TARGET.search(r.get("data", "") or "")
        target = m.group(1).rstrip(":") if m else None
        if target and target.upper().startswith(("ARGS:", "REQUEST_COOKIES:", "REQUEST_HEADERS:")):
            lines.append(f"ctl:ruleRemoveTargetById={r['id']};{target}")
            targets.append(f"{r['id']} on {target}")
        else:
            lines.append(f"ctl:ruleRemoveById={r['id']}")
            targets.append(f"{r['id']} (whole rule)")
    safe_path = re.sub(r'["\\\s]', "", path)
    rule = f'SecRule REQUEST_FILENAME "@streq {safe_path}" "id:{rid},phase:1,pass,nolog,{",".join(lines)}"'
    mal_same = db.one("SELECT COUNT(*) AS n FROM events WHERE label='malicious' AND uri LIKE ?", (safe_path + "%",))["n"]
    sid = f"SUG-{int(time.time() * 1000) % 10**10}"
    db.x("INSERT INTO suggestions(id, created, kind, status, title, rationale, rule, evidence, backtest) VALUES(?,?,?,?,?,?,?,?,?)",
         (sid, time.time(), "exclusion", "pending", f"Exclusion for {safe_path}: {', '.join(targets)[:80]}",
          f"An analyst marked blocked event {ev['id']} as legitimate. This narrowly scoped exclusion stops those CRS rules firing for that "
          f"parameter on {safe_path} only. Other rules and paths stay protected.",
          rule, json.dumps({"event": ev["id"], "rules": [r["id"] for r in attack]}),
          json.dumps({"malicious_events_same_path": mal_same, "warning": "Labelled attacks exist on this path. Review carefully." if mal_same else ""})))
    return sid
