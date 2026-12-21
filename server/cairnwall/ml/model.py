"""Multinomial logistic regression over hashed sparse features, trained with AdaGrad.

Small, fast (about 1 ms per request in pure Python) and fully explainable: each prediction can be
broken down into the request fragments that pushed it towards an attack class.
"""

import json
import math
import random
import re
import time

from . import features

CLASSES = ["benign", "sqli", "xss", "traversal", "cmdi", "ssrf", "jndi", "ssti"]


class Model:
    def __init__(self, classes=None, weights=None, bias=None, meta=None):
        self.classes = classes or list(CLASSES)
        self.k = len(self.classes)
        self.w = weights or {}
        self.b = bias or [0.0] * self.k
        self.meta = meta or {}

    # -- inference --------------------------------------------------------------
    def _logits(self, feats):
        z = list(self.b)
        w = self.w
        for f in feats:
            row = w.get(f)
            if row is not None:
                for j in range(self.k):
                    z[j] += row[j]
        return z

    @staticmethod
    def _softmax(z):
        m = max(z)
        e = [math.exp(v - m) for v in z]
        s = sum(e)
        return [v / s for v in e]

    def proba(self, feats):
        return self._softmax(self._logits(feats))

    def predict(self, method, uri, headers=None, body=""):
        feats, _, _ = features.extract(method, uri, headers, body)
        p = self.proba(feats)
        mal = 1.0 - p[0]
        top = max(range(1, self.k), key=lambda j: p[j])
        return {"score": round(mal * 100, 1), "class": self.classes[top] if mal >= 0.5 else "benign",
                "attack_class": self.classes[top], "probs": {c: round(v, 4) for c, v in zip(self.classes, p)}}

    def explain(self, method, uri, headers=None, body="", top=6):
        feats, text, names = features.extract(method, uri, headers, body, with_names=True)
        p = self.proba(feats)
        j = max(range(1, self.k), key=lambda c: p[c])
        contrib = []
        for f in feats:
            row = self.w.get(f)
            if row is None:
                continue
            c = row[j] - row[0]
            if abs(c) > 1e-6:
                contrib.append((c, names.get(f, "")))
        contrib.sort(reverse=True)
        gen = features._DIGITS.sub("0", text)
        padded = f" {gen} "
        # Map positively-contributing character n-grams back onto the text and merge into fragments.
        score_at = [0.0] * len(padded)
        for c, name in contrib:
            if c <= 0 or not name.startswith("c"):
                continue
            gram = name[1:]
            for m in re.finditer(re.escape(gram), padded):
                for i in range(m.start(), m.end()):
                    score_at[i] += c / len(gram)
        frags, cur, cur_s = [], [], 0.0
        thresh = max(0.05, 0.3 * max(score_at or [0]))
        for i, ch in enumerate(padded):
            if score_at[i] > thresh:
                cur.append(ch)
                cur_s += score_at[i]
            elif cur:
                frags.append(("".join(cur).strip(), cur_s))
                cur, cur_s = [], 0.0
        if cur:
            frags.append(("".join(cur).strip(), cur_s))
        frags = sorted([f for f in frags if len(f[0]) >= 2], key=lambda f: -f[1])[:top]
        tokens = [{"feature": n, "weight": round(c, 3)} for c, n in contrib[:top] if not n.startswith("c")]
        against = [{"feature": n, "weight": round(c, 3)} for c, n in sorted(contrib)[:3] if c < 0]
        return {
            "class": self.classes[j], "score": round((1 - p[0]) * 100, 1),
            "fragments": [{"text": t, "weight": round(s, 3)} for t, s in frags],
            "signals": tokens, "against": against, "normalized": text[:600],
        }

    # -- training ---------------------------------------------------------------
    @classmethod
    def train(cls, samples, epochs=4, lr=0.5, l2=1e-4, seed=7, progress=None):
        """samples: list of (feature_set, class_index, weight)."""
        m = cls()
        k = m.k
        w, g2 = {}, {}
        b, gb = [0.0] * k, [1e-8] * k
        rnd = random.Random(seed)
        order = list(range(len(samples)))
        counts = [0] * k
        for _, y, _ in samples:
            counts[y] += 1
        total = len(samples)
        cw = [total / (k * c) if c else 0.0 for c in counts]  # balance classes
        for ep in range(epochs):
            rnd.shuffle(order)
            for n, idx in enumerate(order):
                feats, y, sw = samples[idx]
                z = list(b)
                for f in feats:
                    row = w.get(f)
                    if row is not None:
                        for j in range(k):
                            z[j] += row[j]
                p = cls._softmax(z)
                scale = sw * cw[y]
                grad = [(p[j] - (1.0 if j == y else 0.0)) * scale for j in range(k)]
                for j in range(k):
                    gb[j] += grad[j] * grad[j]
                    b[j] -= lr * grad[j] / math.sqrt(gb[j])
                for f in feats:
                    row = w.get(f)
                    if row is None:
                        row = w[f] = [0.0] * k
                        g2[f] = [1e-8] * k
                    acc = g2[f]
                    for j in range(k):
                        gj = grad[j] + l2 * row[j]
                        if gj:
                            acc[j] += gj * gj
                            row[j] -= lr * gj / math.sqrt(acc[j])
                if progress and n % 2000 == 0:
                    progress((ep + n / len(order)) / epochs)
        m.w = {f: [round(v, 4) for v in row] for f, row in w.items() if max(abs(v) for v in row) > 5e-4}
        m.b = [round(v, 4) for v in b]
        m.meta = {"trained": time.time(), "samples": total, "epochs": epochs, "features": len(m.w)}
        return m

    # -- persistence ------------------------------------------------------------
    def save(self, path):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"format": "cairnwall-logreg-v1", "classes": self.classes, "bias": self.b,
                       "meta": self.meta, "dim_bits": features.DIM_BITS,
                       "w": {str(f): row for f, row in self.w.items()}}, fh, separators=(",", ":"))

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return cls(d["classes"], {int(f): row for f, row in d["w"].items()}, d["bias"], d.get("meta"))
