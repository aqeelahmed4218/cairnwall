"""Generate a steady mix of normal browsing and occasional attacks for demonstrations.

    python tools/traffic_gen.py http://localhost:8080 --rps 3 --attack-ratio 0.1 --minutes 10

Normal requests come from the synthetic benign generator; attacks from the attack grammar. Only run
against a deployment you own.
"""

import argparse
import random
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server.cairnwall.ml import corpus  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--rps", type=float, default=2.0)
    ap.add_argument("--attack-ratio", type=float, default=0.1)
    ap.add_argument("--minutes", type=float, default=5)
    a = ap.parse_args()
    r = random.Random()
    end = time.time() + a.minutes * 60
    n = blocked = 0
    while time.time() < end:
        if r.random() < a.attack_ratio:
            m, uri, h, body = corpus.attack(r, r.choice(list(corpus.FAMILIES)))
        else:
            m, uri, h, body = corpus.benign(r)
        h = {k: v for k, v in h.items() if k != "cookie" or r.random() < .5}
        req = urllib.request.Request(a.base.rstrip("/") + uri, data=body.encode() if body else None, headers=h, method=m)
        try:
            with urllib.request.urlopen(req, timeout=10):
                pass
        except urllib.error.HTTPError as e:
            blocked += e.code == 403
        except Exception as e:
            print("error:", e)
        n += 1
        if n % 50 == 0:
            print(f"{n} requests sent, {blocked} blocked")
        time.sleep(1 / a.rps)
    print(f"done: {n} requests, {blocked} blocked")


if __name__ == "__main__":
    main()
