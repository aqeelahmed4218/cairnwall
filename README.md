# Cairnwall: AI-assisted Next-Generation WAF

> **Mark the path. Hold the line.**

Cairnwall is a working Web Application Firewall with a management console:

- **Enforcement:** Caddy and **Coraza** running the **OWASP Core Rule Set 4.x** in front of your application.
- **Local ML model** (no external AI service) that scores every request inline and feeds the blocking decision.
- **Explanations** for every detection: evidence, ML fragments, decoding layers, OWASP/MITRE mapping.
- **Human-supervised learning loop** that retrains the model from labelled traffic and turns missed attacks and false positives into backtested rule changes a person approves.

Measured locally on a 136-request benchmark sent through the running edge:

| Configuration | Attacks blocked | Legitimate requests blocked |
|---|---|---|
| OWASP CRS alone | 87% | 0% |
| CRS + Cairnwall ML | 100% | 0% |

The benchmark is small, so treat these numbers as indicative. Details are in [docs/ENGINE.md](docs/ENGINE.md).

## Run the real engine locally

Requirements: Python 3.10+, and a Caddy binary built with `github.com/corazawaf/coraza-caddy/v2` placed at `bin\caddy.exe`. You can get one from caddyserver.com/download by adding that plugin.

```powershell
python -m server.run
```

- Protected demo site: <http://localhost:8080/>. Its home page has links that send real attack payloads.
- Console: <http://localhost:8080/cairnwall/>. User `admin`; the password is printed at start, or set `CAIRNWALL_ADMIN_PASSWORD`.
- Attack test, run in a second terminal:

  ```powershell
  python tools/attack_test.py http://localhost:8080
  ```

- Background demo traffic:

  ```powershell
  python tools/traffic_gen.py http://localhost:8080
  ```

## Deploy

- **Real engine:** use `Dockerfile` on Render (`render.yaml`), Fly.io (`fly.toml`) or any Docker host. See [docs/DEPLOY.md](docs/DEPLOY.md).
- **Static demo console only:** run `python scripts/build_static.py`, then drop `dist/` on Netlify. A static host cannot run a WAF, so there the Live Engine pages show "not connected".

Routing is hash-based (`#/live`, `#/traffic?win=3600`), so no redirect rules are needed.

## What's inside

Every console page works on real data from the running engine. Without an engine (for example a static copy), pages say "not connected" rather than showing invented data.

| Page | What it does |
|---|---|
| Overview | 24-hour summary, component health, latest blocked attacks, items waiting for review |
| Live Monitor | Every inspected request; explanation drawer with evidence; labelling; IP blocking; attackers, campaigns, anomalies |
| Traffic Analytics | Decisions over time, status codes, methods, user agents, ML score distribution, top paths and clients |
| Incidents | Campaigns become incidents; workflow, assignee, notes, timeline, IP containment, Markdown export |
| Posture & OWASP | Score from real config, model quality and traffic; honest OWASP Top 10 coverage; threat classification |
| Waymark AI | Plain-English questions and briefings answered locally from recorded events (no LLM) |
| Learning & Model | Retrain, evaluation gate, promote or roll back; learned-rule and exclusion suggestions; request tester |
| Engine & Rules | Engine mode, CRS paranoia/threshold, ML mode; custom and learned rules; IP lists; generated config; audit log |
| Rule Builder | Build a rule without SecLang, backtest it on recorded traffic, deploy with a validated hot reload |
| System Health | Live checks of edge, Coraza, CRS, audit pipeline, model, upstream, storage, control plane |
| Reports | Period report as standalone HTML, events CSV export |
| Settings, Documentation | Console preferences; product, engine, brand and design reference |

The earlier simulated pages (EDR, antivirus, IDS/IPS, assets, applications and so on) were removed because no real engine sits behind them. Their code is kept in `archive/removed-pages/` (never served or deployed).

Keyboard: `Ctrl K` (or `/`) opens the command palette and traffic search, `?` lists shortcuts, and `[` collapses the sidebar.

## Documentation

- [docs/ENGINE.md](docs/ENGINE.md): the real WAF engine, ML model, learning loop, measured results and limits
- [docs/BRAND.md](docs/BRAND.md): name rationale, availability findings, logo, palette, typography, voice
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): information architecture, screen inventory, target system architecture, tech recommendations, implementation plan
- [docs/DESIGN-SYSTEM.md](docs/DESIGN-SYSTEM.md): tokens, components, data-visualisation rules, accessibility
- [docs/DEPLOY.md](docs/DEPLOY.md): hosting

## Project layout

```
index.html            entry point (theme is applied before first paint)
netlify.toml          static hosting config + security headers
assets/               favicon
css/tokens.css        design tokens (light / dark / density)
css/app.css           layout and component styles
js/app.js             bootstrap + router outlet
js/shell.js           sidebar, top bar, command palette, notifications, roles
js/core/              store (state, RBAC, change workflow, live stream), router, utilities
js/data/              taxonomies (OWASP, categories, MITRE) + deterministic seed dataset
js/ui/                icons, components (DataTable, modal, drawer, toasts…), SVG charts, event inspector
js/pages/             one lazy-loaded module per screen (live.js, learning.js, engine.js = real engine)
js/core/api.js        client for the engine API
engine/Caddyfile      edge: Caddy + Coraza + OWASP CRS + forward_auth to the ML scorer
server/cairnwall/     control plane: ingest (audit log), ML (model, corpus, train), learning loop,
                      enrichment/explanations, analytics, Coraza config generator, HTTP API
server/demo_app.py    demo shop protected by the WAF (not intentionally vulnerable)
server/run.py         supervisor that starts demo app + control plane + edge
server/seed-model.json  model trained on the synthetic corpus
tools/                attack_test.py (benchmark through the edge), traffic_gen.py
scripts/build_static.py  builds dist/ for static hosting
Dockerfile, render.yaml, fly.toml  cloud deployment
```
