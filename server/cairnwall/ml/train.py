"""Training and evaluation. Run `python -m server.cairnwall.ml.train` to build the seed model."""

import sys
import time
from array import array
from urllib.parse import urlencode

from . import benchmark, corpus, features
from .model import CLASSES, Model


def bench_items():
    out = []
    for label, method, path, params, body, headers in benchmark.requests():
        uri = path + ("?" + urlencode(params) if params else "")
        h = {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"}
        if headers:
            h.update({k.lower(): v for k, v in headers.items()})
        out.append((method, uri, h, body or "", label))
    return out


def featurize(items, weight=1.0):
    """Compact int32 arrays instead of Python sets: ~20x less memory (fits small cloud instances)."""
    rows = []
    for method, uri, headers, body, label in items:
        f, _, _ = features.extract(method, uri, headers, body)
        rows.append((array("i", f), CLASSES.index(label) if label in CLASSES else 1, weight))
    return rows


def evaluate(model, items, thresholds=(50, 90)):
    """Binary malicious-vs-benign metrics at each threshold plus a confusion matrix at 50."""
    preds = []
    for method, uri, headers, body, label in items:
        p = model.predict(method, uri, headers, body)
        preds.append((label, p["score"], p["attack_class"]))
    out = {"n": len(items), "thresholds": {}}
    for t in thresholds:
        tp = sum(1 for l, s, _ in preds if l != "benign" and s >= t)
        fn = sum(1 for l, s, _ in preds if l != "benign" and s < t)
        fp = sum(1 for l, s, _ in preds if l == "benign" and s >= t)
        tn = sum(1 for l, s, _ in preds if l == "benign" and s < t)
        tpr = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        prec = tp / max(1, tp + fp)
        out["thresholds"][str(t)] = {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "recall": round(tpr, 4), "fpr": round(fpr, 4),
                                     "precision": round(prec, 4), "f1": round(2 * prec * tpr / max(1e-9, prec + tpr), 4)}
    labels = list(CLASSES)
    cm = {a: {b: 0 for b in labels} for a in labels}
    per = {}
    for l, s, c in preds:
        pred = c if s >= 50 else "benign"
        if l in cm:
            cm[l][pred] += 1
    for l in labels:
        tot = sum(cm[l].values())
        if tot:
            per[l] = {"n": tot, "recall": round(cm[l][l] / tot, 4)}
    out["confusion"] = cm
    out["per_class"] = per
    out["errors"] = [{"label": l, "score": s, "request": f"{it[0]} {it[1]}"[:160] + (f" body={it[3][:80]}" if it[3] else "")}
                     for (l, s, _), it in zip(preds, items) if (l != "benign") != (s >= 50)][:40]
    return out


def bootstrap(extra=None, seed=1, progress=None, log=print):
    """Train on the synthetic corpus (+ optional extra labelled samples) and evaluate."""
    t0 = time.time()
    data = corpus.generate(seed=seed)
    split = int(len(data) * 0.85)
    train_items, holdout = data[:split], data[split:]
    log(f"corpus: {len(data)} synthetic requests ({split} train / {len(holdout)} holdout)")
    rows = featurize(train_items)
    if extra:
        rows += extra
        log(f"plus {len(extra)} labelled samples from production traffic")
    model = Model.train(rows, progress=progress)
    metrics = {"synthetic_holdout": evaluate(model, holdout), "benchmark": evaluate(model, bench_items()),
               "train_seconds": round(time.time() - t0, 1), "train_samples": len(rows)}
    return model, metrics


def main():
    from .. import config
    out = sys.argv[1] if len(sys.argv) > 1 else str(config.SEED_MODEL)
    model, metrics = bootstrap(progress=lambda f: print(f"  training {f * 100:5.1f}%", end="\r"))
    model.meta.update({"version": "seed-1", "metrics": metrics})
    model.save(out)
    for name in ("synthetic_holdout", "benchmark"):
        m = metrics[name]["thresholds"]
        print(f"\n{name}: n={metrics[name]['n']}")
        for t, v in m.items():
            print(f"  threshold {t}: recall {v['recall']:.3f}  false-positive rate {v['fpr']:.3f}  precision {v['precision']:.3f}")
        print("  per class recall:", {k: v["recall"] for k, v in metrics[name]["per_class"].items()})
    print(f"\nsaved {out} ({len(model.w)} weights, {metrics['train_seconds']}s)")


if __name__ == "__main__":
    main()
