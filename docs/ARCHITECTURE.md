# Architecture, information architecture and plan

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

Pages from the original concept that had no real engine behind them were removed: WAF dashboard, applications, policies, event explorer, tuning, EDR, antivirus, IDS/IPS, assets, integrations and administration. Their functions either live in the pages above or would need separate security products. The code is kept in `archive/removed-pages/`.

## 2. Screen inventory

| Screen | Purpose | Backed by |
|---|---|---|
| Overview | One-glance status and review queue | `/api/overview`, `/api/health`, `/api/suggestions`, `/api/model`, `/api/events` |
| Live Monitor | Investigate and label traffic | `/api/events`, `/api/events/{id}`, `/api/events/{id}/label`, `/api/attackers`, `/api/campaigns`, `/api/anomalies`, `/api/iplists` |
| Traffic Analytics | Understand traffic shape | `/api/traffic` |
| Learning & Model | Improve detection safely | `/api/model`, `/api/model/retrain`, `/api/model/{v}/promote`, `/api/suggestions`, `/api/test` |
| Engine & Rules | Configure enforcement | `/api/config`, `/api/rules`, `/api/iplists`, `/api/audit` |
| Rule Builder | Author rules safely | `/api/rules/meta`, `/api/rules/backtest`, `/api/rules` |
| System Health | Operate the deployment | `/api/health`, `/api/engine/reload` |
| Reports | Communicate results | `/api/report`, `/api/events` |

## 3. Target system architecture (production)

```
Clients ─TLS─▶ Edge nodes: Envoy/Caddy + Coraza (SecLang) + OWASP CRS 4.x + Cairnwall rule packs
                 │ events (OTLP / JSON)                       ▲ signed, versioned policy bundles
                 ▼                                            │
           Pipeline (Vector → Kafka/Redpanda) ─▶ OpenSearch (hot) ─▶ object storage (cold)
                 │
                 ▼
   Correlation service ◀── Suricata / Zeek sensors · Wazuh + osquery agents · ClamAV / YARA · CrowdSec · MISP
                 │
                 ▼
   Control-plane API (policies, approvals, RBAC, audit log, reports) ◀─▶ Waymark AI service
                 │                                                        (retrieval over events/rules;
                 ▼                                                         read-only tools; outputs are
           Cairnwall Console (web)                                         proposals, never writes)
```

Design principles:

- **Policy as data:** versioned and signed, with every change carrying author, approver and diff.
- **The AI has no write path:** it can only create *proposals*, which pass through the same approval queue as human changes.
- **Open-source engines sit behind adapters,** so components can be upgraded or swapped independently. The Integrations screen shows license, version and health for each.

## 4. Technology recommendations

| Layer | Recommendation |
|---|---|
| Frontend | React 19 + TypeScript, Vite, TanStack Router/Query/Table, Radix primitives, ECharts or visx, Storybook for the design system |
| Realtime | Server-Sent Events or WebSocket for the event stream; server-side aggregation for charts |
| API | Go or Rust control plane; OpenAPI-typed REST; Postgres for config/audit; OpenSearch for events |
| WAF engine | Coraza (Go, SecLang-compatible) embedded in Envoy or Caddy; OWASP CRS 4.x |
| Auth | OIDC/SAML SSO, SCIM, server-enforced RBAC, signed audit log |
| AI | LLM with retrieval over tenant data, tool calls restricted to read-only queries, outputs logged with prompt/version/confidence, human-in-the-loop for all changes |
| Quality | Vitest, Playwright end-to-end tests, axe-core accessibility checks in CI, visual regression tests |

## 5. Implementation plan

1. **Prototype (this repo):** validate IA, workflows and visual language with stakeholders.
2. **Design system:** port the tokens and components to a React library with Storybook and accessibility tests.
3. **WAF core (MVP):**
   - Coraza edge build.
   - Policy bundle compiler.
   - Event pipeline.
   - Screens: WAF Dashboard, Applications, Policies & Approvals, Rules and Event Explorer.
4. **Tuning and posture:** false-positive grouping, exceptions with expiry, OWASP mapping and posture scoring.
5. **Waymark AI (advisory):** event explanations and NL search first, then recommendations, always through approvals.
6. **Supporting modules:** IDS/IPS (Suricata), EDR (Wazuh/osquery/Velociraptor), AV (ClamAV/YARA), then correlation and incidents.
7. **Enterprise:** SSO/SCIM, multi-tenant isolation, reporting/compliance packs, HA and multi-region.

## 6. Prototype implementation notes

- **Stack:** zero-dependency vanilla ES modules, so it can be hosted anywhere without a build. Pages are lazy-loaded via `import()`.
- **Data:** `js/data/seed.js` generates a deterministic dataset with a seeded PRNG, and `js/core/store.js` holds the state.
  - Change-request workflow: `requestChange` → `decideChange` → `applyChange`.
  - RBAC: `can(permission)`.
  - Live event generator.
  - Persistence in localStorage.
- **Custom rule tester:** really evaluates your conditions against stored events in the browser, with simplified SQLi/XSS heuristics.
