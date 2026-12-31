# Architecture

## 1. Information architecture

The console has 13 pages, all backed by the running engine:

```
Overview
Protection
  Live Monitor          ← events, explanations, labelling, attackers, campaigns, anomalies
  Traffic Analytics     ← decisions, status codes, methods, agents, ML score spread, paths, clients
  Incidents             ← campaigns → incidents, workflow, timeline, containment
  Posture & OWASP       ← posture score, OWASP Top 10 coverage, threat classification
Intelligence
  Waymark AI            ← plain-English questions and briefings over recorded events
  Learning & Model      ← retraining, evaluation gate, promotion, suggestions, request tester
Configuration
  Engine & Rules        ← engine/CRS/ML settings, custom & learned rules, IP lists, generated config, audit log
  Rule Builder          ← build → backtest on recorded traffic → deploy
Platform
  System Health · Reports · Settings · Documentation
```

The command palette (`Ctrl K`) searches pages and actions, and turns any text, IP or path into a search of real traffic in the Live Monitor.

## 2. Screen inventory

| Screen | Purpose | Backed by |
|---|---|---|
| Overview | One-glance status and review queue | `/api/overview`, `/api/health`, `/api/suggestions`, `/api/model`, `/api/events` |
| Live Monitor | Investigate and label traffic | `/api/events`, `/api/events/{id}`, `/api/events/{id}/label`, `/api/attackers`, `/api/campaigns`, `/api/anomalies`, `/api/iplists` |
| Traffic Analytics | Understand traffic shape | `/api/traffic` |
| Incidents | Group and respond to attacks | `/api/incidents`, `/api/incidents/{id}` |
| Posture & OWASP | Measure protection | `/api/posture` |
| Waymark AI | Question the recorded data | `/api/assistant/ask`, `/api/assistant/briefing` |
| Learning & Model | Improve detection safely | `/api/model`, `/api/model/retrain`, `/api/model/{v}/promote`, `/api/suggestions`, `/api/test` |
| Engine & Rules | Configure enforcement | `/api/config`, `/api/rules`, `/api/iplists`, `/api/audit` |
| Rule Builder | Author rules safely | `/api/rules/meta`, `/api/rules/backtest`, `/api/rules` |
| System Health | Operate the deployment | `/api/health`, `/api/engine/reload` |
| Reports | Communicate results | `/api/report`, `/api/events` |

## 3. System architecture

```
client ─▶ Caddy edge ─▶ forward_auth ─▶ control plane /ml/check  (ML score, IP lists)
                     ─▶ Coraza WAF: OWASP CRS 4.x + Cairnwall ML rule + custom/learned rules
                     ─▶ protected application, or a 403 block page
Coraza JSON audit log ─▶ control plane (Python) ─▶ SQLite ─▶ HTTP API ─▶ console
```

Design principles:

- **The rule engine stays in charge.** The ML score is one more input to CRS anomaly scoring.
- **A person approves changes.** Suggested rules, exclusions and retrained models are proposals until someone approves them. Automatic promotion exists but is off by default.
- **Bad configurations roll back.** If Coraza rejects a generated configuration, the previous one is restored.
- **Every change is recorded** in the audit log.

See [ENGINE.md](ENGINE.md) for the request path, the model and the learning loop.

## 4. Technology

| Layer | Used |
|---|---|
| Edge and WAF | Caddy 2 with coraza-caddy, OWASP CRS 4.x |
| Control plane | Python standard library, SQLite |
| ML | Logistic regression written in pure Python |
| Console | Plain JavaScript modules and hand-built SVG charts, no build step |
| Access | HTTP basic auth (one administrator), custom-header check against CSRF |
| Deployment | One Docker container, hosted on Render |

## 5. Future work

- Evaluate on public datasets such as CSIC 2010.
- Score request bodies with the ML model before the decision.
- Add rate limiting against brute-force attacks.
- Support several users, with a second person approving changes.
- Move to persistent storage and more than one edge node.
