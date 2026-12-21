# Cairnwall engine: real WAF, local ML, supervised learning

The console has two halves:

- **Live Engine** pages (Live Monitor, Learning & Model, Engine & Rules) talk to a **real, running WAF**.
- All other pages are the simulated product demo.

## Request path

```
client ─▶ Caddy (strips X-Cairnwall-* headers sent by clients)
       ─▶ forward_auth → control plane /ml/check
            • IP blocklist → 403 immediately; allow-list → WAF bypass header
            • ML model scores URL + headers (~1 ms) → X-Cairnwall-Ml-Score / -Class / -Req-Id
       ─▶ Coraza WAF
            coraza.conf-recommended → base.conf → crs-setup → tuning.conf
            → before-crs.conf (allow-list bypass, approved exclusions, custom & learned rules)
            → OWASP CRS 4.x → after-crs.conf (Cairnwall ML rule 9500100)
       ─▶ protected app (demo: Halden Outfitters on 127.0.0.1:9100)
Coraza JSON audit log ─▶ control plane tailer
            • joins to the ML record by request id
            • parses rule matches and anomaly score
            • re-scores with the body
            • classifies, explains and stores events (SQLite)
```

### ML modes

The ML mode controls how the ML score feeds the CRS anomaly score. The default threshold is 90/100.

| Mode | Effect on the anomaly score | Blocks on its own? |
|---|---|---|
| `block` (default) | Adds a critical score (5) | Yes |
| `assist` | Adds a warning score (3) | Only together with CRS evidence |
| `monitor` | Logs only | No |
| `off` | Nothing | No |

## The model

- **Model:** multinomial logistic regression over 8 classes: benign, SQLi, XSS, traversal, command injection, SSRF, JNDI and SSTI.
- **Training:** AdaGrad in pure Python, with no dependencies and no external service.
- **Features** (hashed into 2^18 buckets):
  - character 3–5-grams of the *decoded* request text;
  - word tokens and token bigrams;
  - user-agent tokens;
  - request-shape features: length, symbol density and number of encoding layers.
- **Decoding before scoring:** iterative URL / double-URL / `%uXXXX` / `\xNN` / HTML-entity decoding, lowercasing, removing SQL comments while keeping the content of MySQL `/*!…*/` versioned comments, and generalising digits.
- **Explainability:** every score can be broken down into the request fragments that pushed it towards an attack class. The console highlights them.
- **Seed training data:** `server/cairnwall/ml/corpus.py` generates about 18k synthetic requests: realistic benign traffic, including tricky legitimate inputs, plus 7 attack families with evasions.
  - **This is synthetic data.**
  - Real-world accuracy comes from the labelled traffic you add.

Rebuild the seed model with:

```powershell
python -m server.cairnwall.ml.train
```

## The learning loop

1. **Labels.**
   - Analysts label events in the Live Monitor as *malicious* (with a category) or *benign*.
   - Strong CRS blocks (score ≥ 10) become **weak malicious labels**, capped at 25 per source IP.
   - **Nothing is ever auto-labelled benign.** That would let an attacker teach the model to trust their attacks (data poisoning).
2. **Retrain.** This runs in a separate process, so live scoring isn't slowed. Inputs:
   - the synthetic corpus;
   - analyst labels (weight 3), with 20% held out deterministically for evaluation;
   - weak labels (weight 1).
3. **Evaluation gate.** The candidate must not be worse than the active model on:
   - the independent benchmark (recall and false-positive rate, ±1 point tolerance);
   - the held-out analyst labels.
   A failed candidate stays a candidate. Promoting it anyway requires a written override reason.
4. **Promotion is manual** by default (`auto_promote` is off). Rollback to any retired version is one click.
5. **Rule suggestions:**
   - **Missed attack labelled malicious:** the most influential ML fragment, restricted to attacker-controlled values and widened to whole tokens, becomes a SecLang regex rule. It is backtested against ~4,000 known-benign requests and is only proposed if it matches none of them.
   - **Blocked request labelled benign:** a narrowly scoped exclusion (`ctl:ruleRemoveTargetById` for the matched rules, on that path and parameter only).
   - Approving either writes the Coraza config and hot-reloads it. If Coraza rejects the config, it is rolled back automatically.

## Verified locally (21 Dec 2026, Windows, Caddy v2.11.9 + coraza-caddy v2, OWASP CRS 4.30.0)

The benchmark has 136 requests: 85 public attack payloads and 51 legitimate requests.

| Configuration | Attacks blocked | Legitimate requests blocked |
|---|---|---|
| CRS only (PL1, threshold 5) | 74 / 85 (87%) | 0 / 51 |
| CRS + ML (block ≥ 90) | **85 / 85 (100%)** | 0 / 51 |

The loop was also exercised end to end:

- **Missed attack → learned rule.** A command injection missed with ML off was labelled. The learned rule (`\/bin\/bash`) was approved and hot-loaded into Coraza. A *different* variant was then blocked, and `/binoculars` still passed.
- **False positive → exclusion.** A legitimate contact message mentioning `<script>` tags was blocked by CRS and labelled benign. The approved exclusion let that message through, while a real XSS payload in the same field was still blocked by other CRS rules.
- **Evaluation gate.** Retrained candidates whose benchmark false-positive rate rose to 2% failed the gate and were not promoted.

These numbers come from a small benchmark. They are indicative, not a guarantee of real-world performance.

## Limits

- The ML layer scores URL and headers **inline**. It scores bodies after the decision, for monitoring and training. CRS inspects bodies inline.
- The console is single-admin (HTTP basic auth). The approval steps are real, but there is no separate approver identity.
- The free Render plan has no persistent disk, so events, labels and retrained models reset when the service restarts.
- Protecting a site you host means running it behind this edge (set `CAIRNWALL_UPSTREAM`). It does not protect your own web browsing.
