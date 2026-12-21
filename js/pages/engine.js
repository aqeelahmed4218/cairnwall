// Engine & Rules: real Coraza/CRS configuration, ML mode, custom & learned rules, IP lists, audit log.

import { api, engineStatus, notConnected } from '../core/api.js';
import { esc, dt, timeAgo, on } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, tabs, bindTabs, cardHead, badge, empty, skeleton, toast, confirmDialog, toggle, help } from '../ui/components.js';
import { setQuery } from '../core/router.js';

export function render(root, { query }) {
  let tab = ['settings', 'rules', 'iplists', 'config', 'audit'].includes(query.tab) ? query.tab : 'settings';
  const offs = [];
  root.innerHTML = `${pageHead({ title: 'Engine & Rules', sub: 'Configuration of the real enforcement engine: Caddy + Coraza running the OWASP Core Rule Set, plus the Cairnwall ML rule and your custom rules.' })}<div id="ep">${skeleton(6)}</div>`;
  const host = root.querySelector('#ep');
  let cfg = null;

  engineStatus(true).then(async (st) => {
    if (!st) { host.innerHTML = notConnected('Engine & Rules'); return; }
    await load();
    host.innerHTML = `${statusCard(cfg.engine, st)}${tabs([{ id: 'settings', label: 'Protection settings', icon: 'sliders' }, { id: 'rules', label: 'Custom & learned rules', count: cfg.rules.length }, { id: 'iplists', label: 'IP lists', count: cfg.iplists.length }, { id: 'config', label: 'Generated config' }, { id: 'audit', label: 'Audit log' }], tab)}<div id="pane" class="mt-4"></div>`;
    offs.push(bindTabs(host, (t) => { tab = t; setQuery({ tab }); host.querySelectorAll('[data-tab]').forEach((b) => b.classList.toggle('on', b.dataset.tab === t)); show(); }));
    show();
  });

  async function load() { cfg = await api.get('config'); }
  function show() { const pane = host.querySelector('#pane'); ({ settings, rules, iplists, config: configView, audit })[tab](pane); }

  // ------------------------------------------------------------------ settings
  function settings(pane) {
    const s = cfg.settings;
    const sel = (id, opts, v) => `<select class="select" id="${id}">${opts.map(([val, l]) => `<option value="${val}" ${String(v) === String(val) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
    pane.innerHTML = `<div class="grid g-2">
      <div class="card pad">${cardHead('Rule engine (Coraza + OWASP CRS)')}
        <div class="form-grid">
          <div class="field full"><label for="s-mode">Engine mode ${help('On = block requests whose anomaly score reaches the threshold. Detection only = log what would be blocked. Off = no inspection.')}</label>
            ${sel('s-mode', [['On', 'On: block attacks'], ['DetectionOnly', 'Detection only: log, never block'], ['Off', 'Off: no inspection']], s.engine_mode)}</div>
          <div class="field"><label for="s-pl">Paranoia level ${help('Higher levels enable more rules: better detection, more false positives. PL1 is recommended for most sites, PL2 for sensitive apps.')}</label>
            ${sel('s-pl', [[1, 'PL1: baseline (recommended)'], [2, 'PL2: elevated'], [3, 'PL3: high'], [4, 'PL4: extreme']], s.paranoia)}</div>
          <div class="field"><label for="s-th">Inbound anomaly threshold ${help('Each rule match adds points (critical 5, error 4, warning 3, notice 2). The request is blocked when the total reaches this value. 5 = one critical match.')}</label>
            <input class="input" id="s-th" type="number" min="1" max="100" value="${s.inbound_threshold}"></div>
        </div></div>
      <div class="card pad">${cardHead('Cairnwall ML')}
        <div class="form-grid">
          <div class="field full"><label for="s-ml">ML mode ${help('How the ML score feeds the CRS anomaly score. Block = adds a critical score (5) when over threshold, so it can block on its own. Assist = adds a warning score (3), which blocks only together with CRS evidence. Monitor = logs only.')}</label>
            ${sel('s-ml', [['block', 'Block: ML alone can block'], ['assist', 'Assist: adds to CRS score'], ['monitor', 'Monitor: log only'], ['off', 'Off']], s.ml_mode)}</div>
          <div class="field"><label for="s-mlt">ML threshold (50-100)</label><input class="input" id="s-mlt" type="number" min="50" max="100" value="${s.ml_threshold}"></div>
          <div class="field"><label for="s-ar">Auto-retrain after N new labels (0 = off)</label><input class="input" id="s-ar" type="number" min="0" max="1000" value="${s.auto_retrain_after}"></div>
          <div class="field full row between"><label for="s-al" style="margin:0">Use strong CRS blocks (score ≥ 10) as weak "malicious" labels ${help('Never creates benign labels: that would let attackers poison the model.')}</label>${toggle('s-al', s.auto_label_crs)}</div>
          <div class="field full row between"><label style="margin:0">Auto-promote candidates that pass the evaluation gate ${help('Off by default: a person reviews every model before it enforces.')}</label>${toggle('s-ap', s.auto_promote)}</div>
        </div></div></div>
      <div class="row mt-4"><button class="btn primary" id="save">${icon('check', 'sm')}Apply to WAF</button><span class="small muted">Changes regenerate the Coraza configuration and hot-reload the edge with no downtime. If Coraza rejects the configuration it is rolled back.</span></div>`;
    pane.querySelector('#save').onclick = async () => {
      const v = {
        engine_mode: pane.querySelector('#s-mode').value, paranoia: +pane.querySelector('#s-pl').value, inbound_threshold: +pane.querySelector('#s-th').value,
        ml_mode: pane.querySelector('#s-ml').value, ml_threshold: +pane.querySelector('#s-mlt').value, auto_retrain_after: +pane.querySelector('#s-ar').value,
        auto_label_crs: pane.querySelector('[name="s-al"]').checked, auto_promote: pane.querySelector('[name="s-ap"]').checked,
      };
      const risky = v.engine_mode !== 'On' || v.ml_mode === 'off' || v.paranoia > 2 || v.inbound_threshold > 10;
      if (risky) {
        const r = await confirmDialog({ title: 'Apply these settings?', tone: 'danger', confirmLabel: 'Apply', body: `${v.engine_mode !== 'On' ? '<p><b>The WAF will stop blocking</b> while the engine is not On.</p>' : ''}${v.inbound_threshold > 10 ? '<p>A threshold above 10 lets many single-rule attacks through.</p>' : ''}${v.paranoia > 2 ? '<p>Paranoia 3-4 usually causes many false positives on normal traffic.</p>' : ''}${v.ml_mode === 'off' ? '<p>The ML layer will not contribute to decisions.</p>' : ''}` });
        if (!r) return;
      }
      try { const r = await api.post('config', { settings: v }); toast(esc(r.engine.message), r.engine.applied ? 'good' : 'warning'); await load(); }
      catch (e) { toast(esc(e.message), 'critical'); }
    };
  }

  // ------------------------------------------------------------------ rules
  function rules(pane) {
    pane.innerHTML = `<div class="card"><div class="card-body">${cardHead('Custom & learned rules', { sub: 'Loaded before the OWASP CRS. Learned rules and exclusions come from approved suggestions.' })}</div>
      ${cfg.rules.length ? `<table class="dt"><thead><tr><th class="first">ID</th><th>Kind</th><th>Title</th><th>Source</th><th>Enabled</th><th class="last"></th></tr></thead><tbody>
        ${cfg.rules.map((r) => `<tr><td class="first mono">${r.id}</td><td>${badge(r.kind, r.kind === 'exclusion' ? 'good' : 'critical')}</td><td>${esc(r.title)}<div class="code small mt-2" style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(r.rule)}</div></td>
          <td class="small">${esc(r.source)}<br><span class="subtle">${dt(r.created * 1000)}</span></td><td>${toggle('r-' + r.id, !!r.enabled, { label: 'Enable rule ' + r.id })}</td>
          <td class="last"><button class="btn xs danger" data-del="${r.id}">${icon('trash', 'sm')}</button></td></tr>`).join('')}</tbody></table>` : empty({ title: 'No custom rules yet', body: 'Approve a suggestion under Learning & Model, or write one below.', ic: 'rules' })}</div>
      <div class="card pad mt-4">${cardHead('Write a custom rule in SecLang', { sub: 'One SecRule line (or a chain). IDs 1100000-1199999. Prefer the Rule Builder: it backtests on recorded traffic first.', right: `<a class="btn sm primary" href="#/rules/new">${icon('rules', 'sm')}Open Rule Builder</a>` })}
        <div class="field"><label for="nr-t">Title</label><input class="input" id="nr-t" placeholder="Block access to /admin from outside"></div>
        <div class="field mt-3"><label for="nr-r">Rule</label><textarea class="textarea mono" id="nr-r" rows="3">SecRule REQUEST_FILENAME "@beginsWith /wp-admin" "id:1150001,phase:1,deny,status:403,log,msg:'No WordPress here: probing blocked',tag:'cairnwall-custom',severity:'WARNING'"</textarea></div>
        <button class="btn primary mt-3" id="nr-go">${icon('plus', 'sm')}Add & reload WAF</button></div>`;
    offs.push(on(pane, 'change', '[name^="r-"]', async (e, inp) => {
      const id = inp.name.slice(2);
      try { const r = await api.post(`rules/${id}/${inp.checked ? 'enable' : 'disable'}`); toast(esc(r.engine.message), r.engine.ok ? 'good' : 'critical'); await load(); } catch (err) { toast(esc(err.message), 'critical'); }
    }));
    offs.push(on(pane, 'click', '[data-del]', async (e, b) => {
      const ok = await confirmDialog({ title: `Delete rule ${b.dataset.del}?`, tone: 'danger', confirmLabel: 'Delete', body: 'The rule is removed from the WAF immediately.' });
      if (!ok) return;
      await api.post(`rules/${b.dataset.del}/delete`); await load(); rules(pane);
    }));
    pane.querySelector('#nr-go').onclick = async () => {
      try { const r = await api.post('rules', { title: pane.querySelector('#nr-t').value, rule: pane.querySelector('#nr-r').value.trim() }); toast(esc(r.engine.message), 'good'); await load(); rules(pane); }
      catch (e) { toast(esc(e.message), 'critical'); }
    };
  }

  // ------------------------------------------------------------------ ip lists
  function iplists(pane) {
    pane.innerHTML = `<div class="card pad">${cardHead('Add an address')}
        <div class="row wrap"><input class="input mono" id="ip-a" placeholder="203.0.113.10" style="width:200px"><select class="select" id="ip-l" style="width:auto"><option value="block">Block</option><option value="allow">Allow (bypass WAF)</option></select>
        <select class="select" id="ip-t" style="width:auto"><option value="1">1 hour</option><option value="24" selected>24 hours</option><option value="168">7 days</option><option value="0">Permanent</option></select>
        <input class="input grow" id="ip-r" placeholder="Reason (audit log)"><button class="btn primary" id="ip-go">Add</button></div>
        <p class="small muted mt-2">Blocked addresses are rejected before the WAF rules run. Allow-listed addresses skip CRS entirely: use only for trusted scanners or monitoring.</p></div>
      <div class="card mt-4">${cfg.iplists.length ? `<table class="dt"><thead><tr><th class="first">Address</th><th>List</th><th>Reason</th><th>Added</th><th>Expires</th><th class="last"></th></tr></thead><tbody>
        ${cfg.iplists.map((r) => `<tr><td class="first mono">${esc(r.ip)}</td><td>${badge(r.list, r.list === 'block' ? 'critical' : 'good')}</td><td>${esc(r.reason || '')}</td><td>${timeAgo(r.created * 1000)}</td><td>${r.expires ? dt(r.expires * 1000) : 'never'}</td><td class="last"><button class="btn xs" data-rm="${esc(r.ip)}">Remove</button></td></tr>`).join('')}</tbody></table>`
        : empty({ title: 'No addresses listed', ic: 'ban' })}</div>`;
    pane.querySelector('#ip-go').onclick = async () => {
      try { await api.post('iplists', { ip: pane.querySelector('#ip-a').value, list: pane.querySelector('#ip-l').value, ttl_hours: +pane.querySelector('#ip-t').value, reason: pane.querySelector('#ip-r').value }); toast('Added.', 'good'); await load(); iplists(pane); }
      catch (e) { toast(esc(e.message), 'critical'); }
    };
    offs.push(on(pane, 'click', '[data-rm]', async (e, b) => { await api.del(`iplists/${b.dataset.rm}`); await load(); iplists(pane); }));
  }

  function configView(pane) {
    const f = cfg.engine.files || {};
    pane.innerHTML = `<p class="small muted" style="margin-bottom:12px">These files are generated from the settings above and included around the OWASP CRS in <span class="mono">engine/Caddyfile</span>. Order: coraza.conf-recommended → base.conf → crs-setup → tuning.conf → before-crs.conf → CRS rules → after-crs.conf.</p>
      ${Object.entries(f).map(([n, t]) => `<div class="card pad mt-3">${cardHead(n)}<div class="code" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:360px;overflow:auto">${esc(t || '(empty)')}</div></div>`).join('')}`;
  }

  async function audit(pane) {
    pane.innerHTML = skeleton(5);
    const { audit: rows } = await api.get('audit');
    pane.innerHTML = `<div class="card">${rows.length ? `<table class="dt"><thead><tr><th class="first">Time</th><th>Actor</th><th>Action</th><th>Target</th><th class="last">Detail</th></tr></thead><tbody>
      ${rows.map((r) => `<tr><td class="first nowrap">${dt(r.ts * 1000, true)}</td><td>${esc(r.actor)}</td><td class="mono small">${esc(r.action)}</td><td class="mono small">${esc(r.target || '')}</td><td class="last small" style="overflow-wrap:anywhere;max-width:420px">${esc((r.detail || '').slice(0, 300))}</td></tr>`).join('')}</tbody></table>`
      : empty({ title: 'No actions recorded yet', ic: 'history' })}</div>`;
  }

  return () => offs.forEach((f) => f());
}

function statusCard(eng, st) {
  const cell = (label, ok, val) => `<div class="mini-stat"><span>${label}</span><b class="row" style="gap:6px">${ok === null ? '' : `<span class="status-dot ${ok ? 'good' : 'critical'}"></span>`}${val}</b></div>`;
  return `<div class="card pad" style="margin-bottom:16px"><div class="row wrap" style="gap:32px">
    ${cell('Edge (Caddy)', eng.caddy, eng.caddy ? 'Running' : 'Not running')}
    ${cell('WAF engine', null, esc(eng.coraza ? 'Coraza ' + eng.coraza : 'Coraza (version shown after first request)'))}
    ${cell('Rule set', null, esc(eng.crs || 'OWASP CRS (version shown after first match)'))}
    ${cell('ML model', !!st.model.version, esc(st.model.version || 'training…'))}
    ${cell('Last WAF record', !!eng.last_audit, eng.last_audit ? timeAgo(eng.last_audit * 1000) : 'none yet')}
    ${eng.last_reload ? cell('Last reload', null, timeAgo(eng.last_reload * 1000)) : ''}</div>
    ${eng.last_audit_error ? `<div class="banner warning mt-3">${icon('alert')}<span class="small">Last audit parsing error: <span class="mono">${esc(eng.last_audit_error)}</span></span></div>` : ''}</div>`;
}
