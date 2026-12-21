"""Fire the hand-written benchmark at a Cairnwall-protected site and report what was blocked.

    python tools/attack_test.py http://localhost:8080
    python tools/attack_test.py https://your-app.onrender.com --delay 0.05 --json report.json

Only run this against a deployment you own. A request counts as blocked when the edge answers 403.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server.cairnwall.ml import benchmark  # noqa: E402

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 cairnwall-attack-test"


def send(base, method, path, params, body, headers):
    url = base.rstrip("/") + path + ("?" + urlencode(params) if params else "")
    data = body.encode() if body else None
    h = {"User-Agent": UA}
    if body:
        h["Content-Type"] = "application/json" if body.lstrip().startswith("{") else "application/x-www-form-urlencoded"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, (time.time() - t) * 1000, r.headers.get("X-Cairnwall-Req-Id")
    except urllib.error.HTTPError as e:
        return e.code, (time.time() - t) * 1000, None
    except Exception as e:
        return f"ERR {type(e).__name__}", (time.time() - t) * 1000, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base", help="Base URL of the protected site, e.g. http://localhost:8080")
    ap.add_argument("--delay", type=float, default=0.02)
    ap.add_argument("--json", help="Write a JSON report here")
    a = ap.parse_args()
    results = []
    for label, method, path, params, body, headers in benchmark.requests():
        status, ms, _ = send(a.base, method, path, params, body, headers)
        results.append({"label": label, "method": method, "path": path, "params": params, "body": body, "headers": headers,
                        "status": status, "blocked": status == 403, "ms": round(ms, 1)})
        time.sleep(a.delay)
    fams = {}
    for r in results:
        f = fams.setdefault(r["label"], {"sent": 0, "blocked": 0})
        f["sent"] += 1
        f["blocked"] += r["blocked"]
    print(f"\nCairnwall attack test against {a.base}\n")
    print(f"{'family':<12}{'sent':>6}{'blocked':>9}{'rate':>8}")
    att_sent = att_blk = 0
    for fam, v in fams.items():
        if fam == "benign":
            continue
        att_sent += v["sent"]
        att_blk += v["blocked"]
        print(f"{fam:<12}{v['sent']:>6}{v['blocked']:>9}{v['blocked'] / v['sent']:>8.0%}")
    b = fams.get("benign", {"sent": 0, "blocked": 0})
    print("-" * 35)
    print(f"{'ATTACKS':<12}{att_sent:>6}{att_blk:>9}{att_blk / max(1, att_sent):>8.0%}   (detection rate)")
    print(f"{'BENIGN':<12}{b['sent']:>6}{b['blocked']:>9}{b['blocked'] / max(1, b['sent']):>8.0%}   (false-positive rate: lower is better)")
    errs = [r for r in results if isinstance(r["status"], str)]
    if errs:
        print(f"\n{len(errs)} requests failed to connect, e.g. {errs[0]['status']}")
    missed = [r for r in results if r["label"] != "benign" and not r["blocked"]]
    fps = [r for r in results if r["label"] == "benign" and r["blocked"]]
    if missed:
        print("\nAttacks NOT blocked:")
        for r in missed[:25]:
            print(f"  [{r['label']}] {r['method']} {r['path']} {r['params'] or r['headers'] or ''} -> {r['status']}")
    if fps:
        print("\nLegitimate requests blocked (false positives):")
        for r in fps:
            print(f"  {r['method']} {r['path']} {r['params'] or r['body'] or ''}")
    if a.json:
        Path(a.json).write_text(json.dumps({"base": a.base, "time": time.time(), "summary": fams, "results": results}, indent=1))
        print(f"\nReport written to {a.json}")


if __name__ == "__main__":
    main()
