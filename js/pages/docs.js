// Documentation — product overview, brand identity, design system gallery, architecture, prototype notes.

import { store } from '../core/store.js';
import { esc } from '../core/util.js';
import { icon, logoMark, ICON_NAMES } from '../ui/icons.js';
import { pageHead, tabs, bindTabs, badge, sev, simTag, aiTag, confirmedTag, confidence, kpi, toggle, progress, statusDot, empty, errorState, skeleton, toast, segmented, bindSegmented } from '../ui/components.js';
import { sparkline, donut, scoreRing } from '../ui/charts.js';
import { NAV } from '../shell.js';
import { setQuery } from '../core/router.js';

export function render(root, { query }) {
  let tab = ['product', 'engine', 'brand', 'design', 'arch', 'proto'].includes(query.tab) ? query.tab : 'product';
  const draw = () => {
    root.innerHTML = `${pageHead({ title: 'Documentation', sub: 'How Cairnwall works, its brand and design system, and its limits.' })}
      ${tabs([{ id: 'product', label: 'Product' }, { id: 'engine', label: 'Engine & results' }, { id: 'brand', label: 'Brand identity' }, { id: 'design', label: 'Design system' }, { id: 'arch', label: 'Architecture' }, { id: 'proto', label: 'Limits & demo' }], tab)}
      <div id="pane" class="doc"></div>`;
    const p = root.querySelector('#pane');
    p.innerHTML = { product, engine, brand, design, arch, proto }[tab]();
    if (tab === 'design') p.style.maxWidth = 'none';
  };

  const product = () => `
    <h2>What Cairnwall is</h2>
    <p>Cairnwall is a working <b>Web Application Firewall</b> with a management console. Caddy and <b>Coraza</b> enforce the <b>OWASP Core Rule Set</b> in front of your application, and a <b>local ML model</b> scores every request and feeds the blocking decision. Every detection is explained, and a human-supervised loop retrains the model and turns missed attacks and false positives into rule changes.</p>
    <p>Every page in this console works on real data from the running engine. When the console is opened without an engine behind it (for example a static copy), pages say "not connected" instead of showing invented data.</p>
    <h2>Pages</h2>
    <table><thead><tr><th>Group</th><th>Screens</th></tr></thead><tbody>${NAV.map((g) => `<tr><td><b>${esc(g.group || 'Home')}</b></td><td>${g.items.map((i) => `<a href="${i.href}">${esc(i.label)}</a>`).join(' · ')}</td></tr>`).join('')}</tbody></table>
    <table><thead><tr><th>Screen</th><th>What you can do</th></tr></thead><tbody>
      <tr><td>Overview</td><td>24-hour summary, component health, latest blocked attacks, and everything waiting for your review</td></tr>
      <tr><td>Live Monitor</td><td>Every inspected request with its decision; explanation drawer (evidence, ML fragments, decoding layers, OWASP/MITRE); label malicious or benign; block IPs; attacker profiles, campaigns and anomaly detection</td></tr>
      <tr><td>Traffic Analytics</td><td>Requests by decision, status codes, methods, user agents, ML score distribution, top paths and clients</td></tr>
      <tr><td>Incidents</td><td>Open incidents from detected campaigns or any event; status workflow, assignee, notes, timeline, block sources, export</td></tr>
      <tr><td>Posture & OWASP</td><td>Posture score from real configuration, model quality and traffic, with advice; OWASP Top 10 coverage; threat classification</td></tr>
      <tr><td>Waymark AI</td><td>Ask plain-English questions about recorded traffic, or read a generated briefing (local parser, no LLM)</td></tr>
      <tr><td>Learning & Model</td><td>Model metrics, retrain, evaluation gate, promote or roll back; review learned-rule and exclusion suggestions; test any request against the model</td></tr>
      <tr><td>Engine & Rules</td><td>Engine mode, CRS paranoia and threshold, ML mode; custom and learned rules; IP allow and block lists; generated Coraza config; audit log</td></tr>
      <tr><td>Rule Builder</td><td>Compose a rule without SecLang, backtest it on recorded traffic, deploy with a validated hot reload</td></tr>
      <tr><td>System Health</td><td>Live checks of the edge, Coraza, CRS, audit pipeline, ML model, protected upstream, storage and control plane</td></tr>
      <tr><td>Reports</td><td>Security report for a chosen period (standalone HTML) and events CSV export</td></tr>
    </tbody></table>
    <h2>Access</h2>
    <p>The console is protected by HTTP basic auth at the edge with a single administrator account (<span class="mono">CAIRNWALL_ADMIN_PASSWORD</span>). Every change is recorded in the audit log under Engine & Rules.</p>`;

  const brand = () => `
    <h2>Name: Cairnwall</h2>
    <p>A <b>cairn</b> is a stack of stones that marks a safe path across hard terrain. A <b>wall</b> stops what shouldn't pass. Together the two words say what a WAF does: guide legitimate traffic along a known path and hold the line against everything else. The name is short, easy to say in most languages and clearly descriptive, without the overused “shield/guard/sentinel” vocabulary.</p>
    <p><b>Tagline:</b> “Mark the path. Hold the line.”  ·  <b>AI assistant:</b> Waymark, the marker that tells you which way to go.</p>
    <h3>Preliminary availability findings (21 Dec 2026)</h3>
    <ul><li>Web searches for “Cairnwall” returned no software, security or technology product using the name. The only near-matches were geographic: <i>The Cairnwell</i>, a Scottish mountain.</li>
      <li>RDAP/DNS checks: <span class="mono">cairnwall.io</span>, <span class="mono">cairnwall.ai</span> and <span class="mono">cairnwall.security</span> had no registration records. <span class="mono">cairnwall.com</span> <b>is registered</b> (created 13 Dec 2026, parked at a registrar), so a <span class="mono">getcairnwall.com</span>-style or <span class="mono">.io</span> domain would be needed.</li>
      <li>Rejected candidates: <i>Helmvane</i> (helmvane.com is an active tech-advisory business), <i>Tessaral</i> (too close to the security brands Tesseral, Tesserent and Tessian), <i>Corvane</i> (all main TLDs registered).</li>
      <li><b>No trademark clearance has been performed.</b> Before any commercial use, run a USPTO/EUIPO/WIPO search in Nice classes 9 and 42 and get a qualified legal opinion.</li></ul>
    <h3>Logo</h3>
    <div class="grid g-3" style="margin:12px 0">
      <div class="logo-showcase" style="background:#f5f6f8;color:#2b313b">${logoMark(72, { accent: '#1f7a6d' })}</div>
      <div class="logo-showcase" style="background:#0b0d11;color:#d9dde4">${logoMark(72, { accent: '#3fb8a5' })}</div>
      <div class="logo-showcase" style="background:#1f7a6d;color:#ffffff">${logoMark(72, { accent: '#ffffff' })}</div>
    </div>
    <p>Three offset stones form a cairn. They also read as stacked filter layers: each stone narrower than the one below, the way traffic thins out as it passes through inspection. The small dot is the <b>waymark</b>. It is the only coloured element and stands for intelligence and guidance. There is no shield and no padlock. The mark works at 16 px (favicon) because it is built from three filled shapes.</p>
    <h3>Colour</h3>
    <div class="grid g-6" style="gap:8px;margin:12px 0">
      ${[['Granite 900', '#161a21', '#fff'], ['Granite 600', '#555d6c', '#fff'], ['Mist', '#f5f6f8', '#161a21'], ['Lichen 600', '#1f7a6d', '#fff'], ['Lichen 400', '#3fb8a5', '#0b0d11'], ['Waymark violet', '#6a4ce2', '#fff']].map(([n, h, t]) => `<div class="swatch" style="background:${h};color:${t}">${n}<br>${h}</div>`).join('')}
    </div>
    <p>The palette is mineral and calm: granite neutrals with a lichen-teal accent. Violet is reserved for AI, so model output never looks like a confirmed finding. Status colours (good, warning, serious, critical) and the eight chart colours follow a colour-vision-deficiency-validated reference palette, and colour is always paired with an icon or label.</p>
    <h3>Typography</h3>
    <p>Interface: Inter or the platform UI sans (Segoe UI Variable, SF Pro), at 11–34 px on a 4 px spacing grid. Code, IPs and rule IDs use the platform monospace (Cascadia Code, JetBrains Mono, SF Mono). Table columns use tabular figures.</p>
    <h3>Voice</h3>
    <p>Precise, calm and evidence-first. The product says what happened, how sure it is and what to do next. No fear-based language, no “hacker” imagery and no unexplained acronyms.</p>`;

  const design = () => `
    <h2>Design tokens</h2>
    <p>All colours, spacing, radii, shadows and motion live in <span class="mono">css/tokens.css</span> as CSS custom properties, with selected (not inverted) dark-mode values. Density is switchable via <span class="mono">data-density</span>.</p>
    <div class="grid g-4" style="margin:12px 0">${['--accent', '--ai', '--good', '--warning', '--serious', '--critical', '--info', '--surface-2'].map((v) => `<div class="swatch" style="background:var(${v});color:${['--surface-2', '--warning'].includes(v) ? 'var(--text)' : '#fff'}">${v}</div>`).join('')}</div>
    <div class="grid g-8" style="grid-template-columns:repeat(8,1fr);gap:6px;margin:12px 0">${[1, 2, 3, 4, 5, 6, 7, 8].map((i) => `<div class="swatch" style="background:var(--s${i});height:40px;color:#fff">s${i}</div>`).join('')}</div>
    <h2>Components</h2>
    <div class="grid g-2" style="margin-top:12px">
      <div class="card pad col gap-3"><b>Buttons</b><div class="row wrap"><button class="btn primary">Primary</button><button class="btn">Secondary</button><button class="btn ghost">Ghost</button><button class="btn danger">Danger</button><button class="btn ai">${icon('sparkle')}AI action</button><button class="btn" disabled>Disabled</button></div><div class="row wrap"><button class="btn sm">Small</button><button class="btn xs">Extra small</button>${segmented('demo', [{ value: 'a', label: 'Segment A' }, { value: 'b', label: 'B' }], 'a')}</div></div>
      <div class="card pad col gap-3"><b>Badges & status</b><div class="row wrap">${badge('Neutral')}${badge('Good', 'good')}${badge('Warning', 'warning')}${badge('Serious', 'serious')}${badge('Critical', 'critical')}${badge('Info', 'info')}${badge('Accent', 'accent')}${badge('AI', 'ai')}${simTag()}</div><div class="row wrap">${sev('critical')}${sev('high')}${sev('medium')}${sev('low')}${statusDot('Healthy', 'good')}${statusDot('Degraded', 'warning')}</div></div>
      <div class="card pad col gap-3"><b>AI vs confirmed</b><div class="ai-block small">${aiTag()} Dashed violet border, sparkle icon, confidence meter. ${confidence(0.82)}</div><div class="banner good small">${confirmedTag()} Solid border, check icon, analyst attribution.</div></div>
      <div class="card pad col gap-3"><b>Form controls</b><div class="row wrap"><input class="input" placeholder="Text input"><select class="select"><option>Select</option></select>${toggle('demo', true)}<input type="checkbox" class="checkbox" checked></div>${progress(64, 'warning')}</div>
      <div class="card pad"><b>Data visualisation</b><div class="row wrap mt-3" style="gap:20px">${scoreRing(86, { size: 110 })}${donut([{ label: 'A', value: 5, color: 'var(--s1)' }, { label: 'B', value: 3, color: 'var(--s2)' }, { label: 'C', value: 2, color: 'var(--s3)' }], { size: 110, thickness: 16, centerValue: '10' })}${sparkline([3, 5, 4, 8, 6, 9, 12, 10], { w: 140, h: 40 })}</div></div>
      ${kpi({ label: 'KPI tile', value: '41.8M', delta: '+4.2%', deltaGood: null, meta: 'vs previous 24 h', spark: sparkline([4, 6, 5, 7, 8, 7, 9], { w: 140, h: 26 }) })}
      <div class="card">${empty({ title: 'Empty state', body: 'Explains why nothing is shown and what to do next.', ic: 'search', action: '<button class="btn sm">Clear filters</button>' })}</div>
      <div class="card">${errorState({ title: 'Error state', body: 'Plain-language cause and a retry action.', retry: '<button class="btn sm">Retry</button>' })}</div>
      <div class="card pad"><b>Loading state</b><div class="mt-3">${skeleton(4)}</div></div>
      <div class="card pad col gap-3"><b>Toasts</b><div class="row wrap"><button class="btn sm" data-toast="good">Success</button><button class="btn sm" data-toast="warning">Warning</button><button class="btn sm" data-toast="critical">Error</button><button class="btn sm" data-toast="ai">AI</button></div></div>
    </div>
    <h2>Iconography</h2>
    <p>${ICON_NAMES.length} original line icons on a 24 px grid with a 1.75 stroke and round caps.</p>
    <div class="row wrap" style="gap:14px;margin-top:8px">${ICON_NAMES.map((n) => `<span data-tip="${n}" style="color:var(--text-2)">${icon(n, 'lg')}</span>`).join('')}</div>
    <h2>Interaction principles</h2>
    <ul><li>Every enforcement change goes through a change request with a diff, a justification, a risk rating and an approver.</li><li>Disabled controls stay visible, and a tooltip explains which role is needed.</li><li>Motion is subtle (120–320 ms) and switches off under <span class="mono">prefers-reduced-motion</span>.</li><li>Charts use one y-axis, a recessive grid, colours in a fixed order, hover tooltips and legends. Large differences in magnitude are split into separate charts.</li><li>Keyboard: <span class="kbd">Ctrl K</span> palette, <span class="kbd">/</span> search, <span class="kbd">?</span> shortcuts, <span class="kbd">Esc</span> closes overlays, and focus is trapped inside dialogs.</li></ul>`;

  const arch = () => `
    <h2>Architecture</h2>
    <div class="code" style="white-space:pre">client ─▶ Caddy (edge) ─▶ forward_auth ─▶ Cairnwall control plane /ml/check  (ML score, IP lists)
                       ─▶ Coraza WAF: OWASP CRS 4.x + ML rule + custom/learned rules
                       ─▶ protected application
Coraza JSON audit log ─▶ control plane (Python, stdlib only) ─▶ SQLite ─▶ HTTP API ─▶ this console</div>
    <h2>Technology</h2>
    <table><thead><tr><th>Layer</th><th>Used here</th><th>Production next step</th></tr></thead><tbody>
      <tr><td>Edge / WAF</td><td>Caddy 2 + coraza-caddy, OWASP CRS 4.x</td><td>Multiple edge nodes behind a load balancer, signed config bundles</td></tr>
      <tr><td>Control plane</td><td>Python standard library, SQLite</td><td>Postgres for config/audit, OpenSearch for events, queue between edge and ingest</td></tr>
      <tr><td>ML</td><td>Pure-Python logistic regression over hashed n-grams</td><td>Larger labelled corpus, scheduled retraining, model registry</td></tr>
      <tr><td>Console</td><td>Vanilla ES modules, no build step; hand-built SVG charts</td><td>TypeScript + component library, end-to-end tests in CI</td></tr>
      <tr><td>Auth</td><td>HTTP basic auth (single admin), CSRF header on mutations</td><td>SSO (OIDC/SAML), multiple users and roles, four-eyes approvals</td></tr></tbody></table>
    <h2>Source layout</h2>
    <div class="code">engine/Caddyfile          edge configuration
server/cairnwall/         control plane: ingest, ML, learning loop, explanations, analytics, config generator, API
server/demo_app.py        demo application behind the WAF
server/run.py             supervisor (demo app + control plane + Caddy)
tools/                    attack_test.py, traffic_gen.py
js/pages/                 one module per console page (lazy-loaded)
js/core/api.js            console ↔ engine API client</div>`;

  const engine = () => `
    <h2>The real enforcement engine</h2>
    <p>Every console page reads from this engine. On static hosting (for example Netlify) there is no engine, so pages show "not connected".</p>
    <div class="code" style="white-space:pre">client ─▶ Caddy ─▶ forward_auth: Cairnwall ML scores URL + headers, IP allow/block lists
                 ─▶ Coraza WAF: OWASP Core Rule Set 4.x + Cairnwall ML rule + learned/custom rules
                 ─▶ protected application            (403 block page on attack)
Coraza JSON audit log ─▶ control plane (Python): joins ML + rule matches, explains, stores (SQLite)</div>
    <h3>Components</h3>
    <table><thead><tr><th>Part</th><th>What it is</th></tr></thead><tbody>
      <tr><td>Edge</td><td>Caddy 2 with the <b>coraza-caddy</b> plugin (OWASP Coraza, Apache-2.0), embedding the <b>OWASP CRS</b> 4.x (Apache-2.0). Anomaly scoring: each rule match adds points; the request is blocked at the threshold.</td></tr>
      <tr><td>ML layer</td><td>Local multinomial logistic regression over hashed character n-grams of the decoded request (no external AI service). Its score reaches Coraza through a request header that clients cannot forge, and a Cairnwall rule adds it to the CRS anomaly score.</td></tr>
      <tr><td>Analysis</td><td>Each event gets a deterministic, evidence-based explanation: attack class, technique, impact, OWASP/MITRE mapping, decoded payload layers and the fragments that drove the ML score.</td></tr>
      <tr><td>Learning loop</td><td>Analyst labels + strong-CRS weak labels → candidate model → evaluation gate → human promotion. Missed attacks → backtested rule suggestions; false positives → scoped exclusions. Approvals hot-reload Coraza.</td></tr></tbody></table>
    <h3>Measured results (local test, 21 Dec 2026)</h3>
    <p>136-request hand-written benchmark (85 public attack payloads in 7 families, 51 legitimate requests incl. tricky ones), sent through the running edge with <span class="mono">tools/attack_test.py</span>:</p>
    <table><thead><tr><th>Configuration</th><th>Attacks blocked</th><th>Legitimate blocked</th></tr></thead><tbody>
      <tr><td>OWASP CRS only (PL1, threshold 5)</td><td>74 / 85 (87%)</td><td>0 / 51</td></tr>
      <tr><td>CRS + Cairnwall ML (block mode, ≥ 90)</td><td>85 / 85 (100%)</td><td>0 / 51</td></tr></tbody></table>
    <p class="small muted">A small benchmark: indicative, not a guarantee. The ML model is trained on synthetic data; the benign generator was adjusted once after seeing benchmark false positives. Real-world accuracy has to be measured on your own traffic.</p>
    <h3>Run it</h3>
    <div class="code">python -m server.run                       # local: needs bin/caddy.exe built with coraza-caddy
python tools/attack_test.py http://localhost:8080
docker build -t cairnwall . &amp;&amp; docker run -p 8080:8080 -e CAIRNWALL_ADMIN_PASSWORD=… cairnwall</div>`;

  const proto = () => `
    <h2>Limits</h2>
    <ul><li>The ML layer scores the URL and headers inline. Request bodies are scored after the decision (for monitoring and training); the OWASP CRS inspects bodies inline.</li>
      <li>The model starts from a <b>synthetic</b> training corpus. Real-world accuracy improves only as you label real traffic.</li>
      <li>One administrator account; approvals are real steps but there is no separate approver identity.</li>
      <li>On a host without persistent storage (for example Render's free plan), events, labels and retrained models reset on restart.</li>
      <li>A WAF protects sites you host behind it. It does not protect your own web browsing.</li></ul>
    <h2>Five-minute demo</h2>
    <ol><li><b>Overview:</b> show protection status and what is waiting for review.</li>
      <li>Open the protected site's home page and click the attack links: each returns the Cairnwall block page, while the normal links work.</li>
      <li><b>Live Monitor:</b> open a blocked event and walk through the explanation, the CRS evidence and the ML fragments.</li>
      <li><b>Engine & Rules:</b> set ML mode to Off, run <span class="mono">python tools/attack_test.py &lt;site&gt;</span> (CRS alone), then back to Block and run it again (CRS + ML).</li>
      <li>Label a missed attack as malicious, approve the suggested rule in <b>Learning & Model</b>, and show a variant now being blocked.</li>
      <li><b>Rule Builder:</b> load the "Block scanner user-agents" template, backtest, deploy.</li>
      <li><b>Reports:</b> generate and download the report.</li></ol>`;

  draw();
  const offs = [
    bindTabs(root, (t) => { tab = t; setQuery({ tab }); draw(); }),
    bindSegmented(root, () => {}),
  ];
  const tclick = (e) => { const b = e.target.closest('[data-toast]'); if (b) toast(`This is a ${b.dataset.toast} toast.`, b.dataset.toast); };
  root.addEventListener('click', tclick);
  return () => { offs.forEach((x) => x()); root.removeEventListener('click', tclick); };
}
