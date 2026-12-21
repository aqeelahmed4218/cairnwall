// Rule Builder: compose a custom Coraza rule, backtest it on recorded traffic, deploy it with a hot reload.

import { api, engineStatus, notConnected, CAT_LABEL } from '../core/api.js';
import { esc, fmt, timeAgo, on } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, cardHead, badge, empty, skeleton, toast, confirmDialog, help } from '../ui/components.js';
import { navigate } from '../core/router.js';

const OP_LABEL = { rx: 'matches regex (RE2)', contains: 'contains', streq: 'equals', beginsWith: 'begins with', endsWith: 'ends with', pm: 'contains any of these words', ipMatch: 'is in IP range(s)' };
const TF_LABEL = { urlDecodeUni: 'URL-decode', htmlEntityDecode: 'HTML-entity decode', lowercase: 'Lowercase', compressWhitespace: 'Collapse whitespace', removeWhitespace: 'Remove whitespace', replaceComments: 'Strip /* comments */' };
const ACTIONS = {
  score: { label: 'Add a critical anomaly score (blocks at the default threshold; combines with CRS)', disruptive: 'block', setvar: "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'", sev: 'CRITICAL' },
  deny: { label: 'Deny immediately with HTTP 403', disruptive: 'deny,status:403', setvar: '', sev: 'CRITICAL' },
  log: { label: 'Log only (monitor before enforcing)', disruptive: 'pass', setvar: '', sev: 'NOTICE' },
};
const PRESETS = [
  { name: 'Block a path nobody should reach', title: 'Block WordPress admin probing', action: 'deny', conds: [{ variable: 'REQUEST_FILENAME', operator: 'beginsWith', value: '/wp-admin' }] },
  { name: 'Block scanner user-agents', title: 'Block common attack scanners', action: 'deny', conds: [{ variable: 'REQUEST_HEADERS:User-Agent', operator: 'pm', value: 'sqlmap nikto nuclei acunetix masscan' }] },
  { name: 'Protect /admin to an IP range', title: 'Admin only from office network', action: 'deny', conds: [{ variable: 'REQUEST_FILENAME', operator: 'beginsWith', value: '/admin' }, { variable: 'REMOTE_ADDR', operator: 'ipMatch', value: '10.0.0.0/8,192.168.0.0/16', negate: true }] },
  { name: 'Flag a suspicious parameter pattern', title: 'Suspicious "cmd" parameter', action: 'score', conds: [{ variable: 'ARGS_NAMES', operator: 'rx', value: '^(cmd|exec|shell)$' }] },
];

export function render(root) {
  let meta = null;
  const state = { title: '', action: 'score', conds: [{ variable: 'ARGS', operator: 'contains', value: '', negate: false }], transforms: ['urlDecodeUni', 'htmlEntityDecode', 'lowercase'] };
  const offs = [];
  root.innerHTML = `${pageHead({ title: 'Rule Builder', sub: 'Write a custom WAF rule without SecLang, test it against the traffic Cairnwall has actually recorded, then deploy it to Coraza.', crumbs: [{ label: 'Engine & Rules', href: '#/engine?tab=rules' }, { label: 'Rule Builder' }] })}<div id="rb">${skeleton(6)}</div>`;
  const host = root.querySelector('#rb');

  engineStatus(true).then(async (st) => {
    if (!st) { host.innerHTML = notConnected('The Rule Builder'); return; }
    meta = await api.get('rules/meta');
    draw();
  });

  const clean = (s) => String(s || '').replace(/['"\\\n\r]/g, '').slice(0, 100);

  function seclang() {
    const a = ACTIONS[state.action];
    const id = meta.next_id;
    const tfs = ['t:none', ...state.transforms.map((t) => 't:' + t)].join(',');
    const n = state.conds.length;
    return state.conds.map((c, i) => {
      const op = `${c.negate ? '!' : ''}@${c.operator} ${c.value}`;
      const tfsHere = c.variable === 'REMOTE_ADDR' ? 't:none' : tfs;
      const last = i === n - 1;
      const parts = i === 0
        ? [`id:${id}`, 'phase:2', a.disruptive, 'log', tfsHere, `msg:'${clean(state.title) || 'Cairnwall custom rule'}'`, `logdata:'Matched %{MATCHED_VAR_NAME}'`, "tag:'cairnwall-custom'", `severity:'${a.sev}'`]
        : [tfsHere];
      if (last && a.setvar) parts.push(a.setvar);
      if (!last) parts.push('chain');
      return `SecRule ${c.variable} "${op}" "${parts.join(',')}"`;
    }).join('\n');
  }

  function problems() {
    const p = [];
    if (!state.title.trim()) p.push('Give the rule a title.');
    state.conds.forEach((c, i) => {
      if (!c.value.trim()) p.push(`Condition ${i + 1} needs a value.`);
      if (c.value.includes('"')) p.push(`Condition ${i + 1}: double quotes are not allowed.`);
      if (c.operator === 'rx') { try { new RegExp(c.value); } catch { p.push(`Condition ${i + 1}: invalid regular expression.`); } if (/\(\?[=!<]|\\[1-9]/.test(c.value)) p.push(`Condition ${i + 1}: RE2 has no lookarounds or backreferences.`); }
    });
    return p;
  }

  function draw() {
    const sel = (cls, opts, v, i) => `<select class="select" data-${cls}="${i}">${opts.map(([val, l]) => `<option value="${esc(val)}" ${val === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
    host.innerHTML = `
      <div class="card pad" style="margin-bottom:16px"><div class="row wrap" style="gap:8px"><span class="small muted">Start from a template:</span>${PRESETS.map((p, i) => `<button class="btn xs" data-preset="${i}">${esc(p.name)}</button>`).join('')}</div></div>
      <div class="grid g-2">
        <div class="col gap-3">
          <div class="card pad">${cardHead('1. What should it match?', { sub: 'All conditions must match (AND). Up to 5.' })}
            <div class="field"><label for="rb-title">Title (shown in logs)</label><input class="input" id="rb-title" value="${esc(state.title)}" placeholder="e.g. Block access to backup files"></div>
            ${state.conds.map((c, i) => `<div class="card pad mt-3" style="background:var(--surface-2)"><div class="row between"><b class="small">Condition ${i + 1}</b>${state.conds.length > 1 ? `<button class="btn xs ghost" data-rm="${i}">${icon('x', 'sm')}Remove</button>` : ''}</div>
              <div class="form-grid mt-2">
                <div class="field"><label>Inspect</label>${sel('var', Object.entries(meta.variables), c.variable, i)}</div>
                <div class="field"><label>Condition</label>${sel('op', meta.operators.map((o) => [o, OP_LABEL[o]]), c.operator, i)}</div>
                <div class="field full"><label>Value ${c.operator === 'pm' ? help('Space-separated words; any one matching is enough.') : c.operator === 'ipMatch' ? help('Comma-separated IPs or CIDR ranges.') : c.operator === 'rx' ? help('Go/RE2 syntax, applied after the transformations below.') : ''}</label><input class="input mono" data-val="${i}" value="${esc(c.value)}"></div>
                <label class="row full small" style="gap:8px"><input type="checkbox" class="checkbox" data-neg="${i}" ${c.negate ? 'checked' : ''}> Negate (match when this is <b>not</b> true)</label>
              </div>${c.variable === 'REMOTE_ADDR' ? '<p class="xs subtle mt-2">REMOTE_ADDR is the address Caddy sees. Behind a cloud load balancer that is the balancer, so prefer the IP lists on Engine & Rules.</p>' : ''}</div>`).join('')}
            ${state.conds.length < 5 ? `<button class="btn sm mt-3" id="rb-add">${icon('plus', 'sm')}Add condition</button>` : ''}
          </div>
          <div class="card pad">${cardHead('2. Normalise before matching', { sub: 'Attackers encode payloads; decoding first makes rules hard to evade.' })}
            <div class="row wrap" style="gap:14px">${meta.transforms.map((t) => `<label class="row small" style="gap:6px"><input type="checkbox" class="checkbox" data-tf="${t}" ${state.transforms.includes(t) ? 'checked' : ''}>${esc(TF_LABEL[t] || t)}</label>`).join('')}</div></div>
          <div class="card pad">${cardHead('3. What should happen?')}
            <div class="col gap-2">${Object.entries(ACTIONS).map(([k, a]) => `<label class="row small" style="gap:8px"><input type="radio" name="rb-act" value="${k}" ${state.action === k ? 'checked' : ''}>${esc(a.label)}</label>`).join('')}</div></div>
        </div>
        <div class="col gap-3">
          <div class="card pad">${cardHead('Generated SecLang', { sub: `Rule id ${meta.next_id}. Loaded before the OWASP CRS.` })}<div class="code" id="rb-code" style="white-space:pre-wrap;overflow-wrap:anywhere"></div>
            <div id="rb-problems" class="mt-2"></div>
            <div class="row wrap mt-3"><button class="btn" id="rb-test">${icon('history', 'sm')}Backtest on recorded traffic</button><button class="btn primary" id="rb-deploy">${icon('shield', 'sm')}Deploy to WAF</button></div></div>
          <div class="card pad" id="rb-result">${empty({ title: 'Not tested yet', body: 'Backtest shows which recorded requests this rule would have matched, including legitimate ones, before it touches live traffic.', ic: 'history' })}</div>
        </div></div>`;
    refreshCode();
  }

  function refreshCode() {
    host.querySelector('#rb-code').textContent = seclang();
    const p = problems();
    host.querySelector('#rb-problems').innerHTML = p.map((x) => `<div class="small" style="color:var(--warning-ink)">${icon('alert', 'sm')} ${esc(x)}</div>`).join('');
    host.querySelector('#rb-deploy').disabled = p.length > 0;
    host.querySelector('#rb-test').disabled = state.conds.some((c) => !c.value.trim());
  }

  const body = () => ({ conditions: state.conds.map((c) => ({ ...c, value: c.value.trim() })), transforms: state.transforms });

  offs.push(on(host, 'click', '[data-preset]', (e, b) => {
    const p = PRESETS[+b.dataset.preset];
    Object.assign(state, { title: p.title, action: p.action, conds: p.conds.map((c) => ({ negate: false, ...c })) });
    draw();
  }));
  offs.push(on(host, 'input', '#rb-title', (e, i) => { state.title = i.value; refreshCode(); }));
  offs.push(on(host, 'input', '[data-val]', (e, i) => { state.conds[+i.dataset.val].value = i.value; refreshCode(); }));
  offs.push(on(host, 'change', '[data-var]', (e, s) => { state.conds[+s.dataset.var].variable = s.value; draw(); }));
  offs.push(on(host, 'change', '[data-op]', (e, s) => { state.conds[+s.dataset.op].operator = s.value; draw(); }));
  offs.push(on(host, 'change', '[data-neg]', (e, c) => { state.conds[+c.dataset.neg].negate = c.checked; refreshCode(); }));
  offs.push(on(host, 'change', '[data-tf]', (e, c) => { const t = c.dataset.tf; state.transforms = c.checked ? meta.transforms.filter((x) => x === t || state.transforms.includes(x)) : state.transforms.filter((x) => x !== t); refreshCode(); }));
  offs.push(on(host, 'change', '[name="rb-act"]', (e, r) => { state.action = r.value; refreshCode(); }));
  offs.push(on(host, 'click', '#rb-add', () => { state.conds.push({ variable: 'ARGS', operator: 'contains', value: '', negate: false }); draw(); }));
  offs.push(on(host, 'click', '[data-rm]', (e, b) => { state.conds.splice(+b.dataset.rm, 1); draw(); }));

  offs.push(on(host, 'click', '#rb-test', async () => {
    const out = host.querySelector('#rb-result');
    out.innerHTML = skeleton(4);
    try {
      const r = await api.post('rules/backtest', body());
      const s = r.stats;
      const risky = s.labelled_benign + s.allowed_unflagged;
      out.innerHTML = `${cardHead('Backtest result', { sub: `Checked the ${fmt(s.checked)} most recent recorded requests.` })}
        <div class="grid g-3">${[['Would match', s.matches, ''], ['Already blocked', s.blocked, ''], ['Legitimate-looking matches', risky, risky ? 'warning' : 'good']].map(([l, v, t]) => `<div class="mini-stat"><span>${l}</span><b class="num" style="${t === 'warning' ? 'color:var(--warning-ink)' : t === 'good' ? 'color:var(--good-ink)' : ''}">${fmt(v)}</b></div>`).join('')}</div>
        <p class="small muted mt-2">${s.labelled_malicious ? `${fmt(s.labelled_malicious)} labelled attacks matched. ` : ''}${risky ? `<b>${fmt(risky)} matched requests were allowed with no attack signals or were labelled benign.</b> These could be false positives: check the samples, or deploy as "log only" first.` : s.matches ? 'No matches on unflagged or benign-labelled traffic.' : 'Nothing in recorded traffic matched. The rule may still be right for traffic you have not seen yet.'}</p>
        ${r.samples.length ? `<table class="dt mt-3"><thead><tr><th class="first">When</th><th>Request</th><th>Decision</th><th class="last">Matched value</th></tr></thead><tbody>${r.samples.map((x) => `<tr><td class="first nowrap small">${timeAgo(x.ts * 1000)}</td><td class="mono small" style="overflow-wrap:anywhere;max-width:260px">${esc(x.method)} ${esc(x.uri)}</td><td>${x.verdict === 'blocked' ? badge('Blocked', 'critical') : x.category ? badge('Flagged', 'warning') : badge('Allowed', 'good')}${x.label ? ' ' + badge(x.label, x.label === 'malicious' ? 'critical' : 'good') : ''}</td><td class="last mono xs" style="overflow-wrap:anywhere;max-width:200px">${esc(x.matched)}</td></tr>`).join('')}</tbody></table>` : ''}`;
    } catch (e) { out.innerHTML = empty({ title: 'Backtest failed', body: esc(e.message), ic: 'alert' }); }
  }));

  offs.push(on(host, 'click', '#rb-deploy', async () => {
    const ok = await confirmDialog({ title: 'Deploy this rule to the live WAF?', confirmLabel: 'Deploy', body: `<p>The rule is added before the OWASP CRS and Coraza hot-reloads immediately. If Coraza rejects it, nothing changes. You can disable or delete it under Engine & Rules.</p><div class="code mt-3" style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(seclang())}</div>` });
    if (!ok) return;
    try {
      const r = await api.post('rules', { title: state.title.trim(), rule: seclang() });
      toast(esc(r.engine.message), r.engine.applied ? 'good' : 'warning', { action: { label: 'View rules', onClick: () => navigate('engine', { tab: 'rules' }) } });
      meta = await api.get('rules/meta');
      draw();
    } catch (e) { toast(esc(e.message), 'critical'); }
  }));

  return () => offs.forEach((f) => f());
}
