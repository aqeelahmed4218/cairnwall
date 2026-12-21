"""Training worker run in a separate process so pure-Python training never slows inline request scoring.

    python -m server.cairnwall.ml.train_job job.json

job.json: {"train": [[method, uri, headers, body, label, weight], ...], "out": "model.json", "metrics_out": "metrics.json"}
Prints "PROGRESS <0..1>" lines on stdout.
"""

import json
import sys
from array import array

from . import features, train
from .model import CLASSES


def main():
    job = json.load(open(sys.argv[1], encoding="utf-8"))
    extra = []
    for m, u, h, b, label, w in job["train"]:
        f, _, _ = features.extract(m, u, h, b)
        extra.append((array("i", f), CLASSES.index(label) if label in CLASSES else 1, float(w)))
    model, metrics = train.bootstrap(extra=extra, seed=1, log=lambda *_: None,
                                     progress=lambda f: print(f"PROGRESS {f:.3f}", flush=True))
    held = [tuple(x) for x in job.get("holdout", [])]
    metrics["analyst_holdout"] = train.evaluate(model, held) if held else None
    model.save(job["out"])
    json.dump(metrics, open(job["metrics_out"], "w", encoding="utf-8"))
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
