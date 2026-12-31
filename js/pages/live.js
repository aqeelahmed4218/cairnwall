// Live Monitor: real traffic decisions from the Cairnwall engine (Coraza + OWASP CRS + local ML).

import { api, engineStatus, notConnected, CAT_LABEL, LABEL_CATS } from '../core/api.js';
import { esc, fmt, timeAgo, dt, compact, debounce, on } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, tabs, bindTabs, kpi, cardHead, badge, sev, empty, skeleton, toast, openDrawer, DataTable, hbarList, segmented, bindSegmented, help } from '../ui/components.js';
import { timeSeries, barChart, legend } from '../ui/charts.js';
import { setQuery } from '../core/router.js';

const VERDICT = (e) => e.verdict === 'blocked' ? badge('Blocked', 'critical', 'ban') : e.category ? badge('Allowed · flagged', 'warning', 'alert') : badge('Allowed', 'good', 'check');
const SEV = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info' };
const byLabel = { crs: 'OWASP CRS', ml: 'Cairnwall ML', custom: 'Custom / learned rule', blocklist: 'IP blocklist', other: 'Other' };

export function render(root, { query }) {
  let tab = ['monitor', 'attackers', 'campaigns', 'anomalies'].includes(query.tab) ? query.tab : 'monitor';
  let win = ['3600', '86400', '604800'].includes(query.win) ? +query.win : 86400;
  let filter = query.f || 'all';
  let paused = false;
  let events = [];
  let timer = null;
  const cleanups = [];
  let table = null;

  root.innerHTML = `${pageHead({ title: 'Live Monitor', sub: 'Real requests inspected by the Cairnwall edge: OWASP CRS on Coraza plus the local ML model. Every decision is recorded and explained.' })}<div id="lm">${skeleton(6)}</div>`;
  const host = root.querySelector('#lm');

  engineStatus(true).then((st) => {
    if (!st) { host.innerHTML = notConnected('The Live Monitor'); return; }
    draw(st);
  });

  function draw(st) {
    const eng = st.engine || {};
    host.innerHTML = `
      <div class="banner ${eng.caddy ? 'good' : 'warning'}" style="margin-bottom:14px">${icon(eng.caddy ? 'checkCircle' : 'alert')}<div class="small">
        ${eng.caddy ? `<b>Engine online.</b> Coraza ${esc(eng.coraza || '')} · ${esc(eng.crs || 'OWASP CRS')} · ML model <b>${esc(st.model.version || 'training…')}</b> · ML mode <b>${esc(st.settings.ml_mode)}</b> at ${st.settings.ml_threshold} · CRS paranoia ${st.settings.paranoia}, threshold ${st.settings.inbound_threshold}.`
        : `<b>The control plane is running but the WAF edge (Caddy + Coraza) is not.</b> Requests are not being inspected. Start it with <code>python -m server.run</code> or check the container logs.`}
        ${eng.last_audit ? ` Last WAF record ${timeAgo(eng.last_audit * 1000)}.` : ''}</div></div>
      ${tabs([{ id: 'monitor', label: 'Monitor', icon: 'activity' }, { id: 'attackers', label: 'Attackers' }, { id: 'campaigns', label: 'Campaigns' }, { id: 'anomalies', label: 'Anomalies' }], tab)}
      <div id="pane" class="mt-4"></div>`;
    cleanups.push(bindTabs(host, (t) => { tab = t; setQuery({ tab, win: win === 86400 ? '' : win }); stop(); draw(st); }));
    const pane = host.querySelector('#pane');
    ({ monitor, attackers, campaigns, anomalies })[tab](pane);
  }

  function stop() { clearInterval(timer); timer = null; cleanups.splice(0).forEach((f) => f && f()); }

  // ------------------------------------------------------------------ monitor
  async function monitor(pane) {
    pane.innerHTML = `<div class="row between wrap" style="margin-bottom:12px">${segmented('win', [{ value: '3600', label: '1 hour' }, { value: '86400', label: '24 hours' }, { value: '604800', label: '7 days' }], String(win))}
      <span class="small muted" id="refreshed"></span></div>
      <div class="grid g-4" id="kpis">${'<div class="card pad">' + skeleton(3) + '</div>'.repeat(1)}</div>
      <div class="grid g-2 mt-4">
        <div class="card pad">${cardHead('Requests inspected', { sub: 'All requests that reached the edge' })}<div class="chart" id="c-req"></div></div>
        <div class="card pad">${cardHead('Attacks', { sub: 'Blocked vs allowed-but-flagged', tip: 'Flagged = CRS or ML saw attack signals but the request stayed below the blocking threshold or the engine is in detection mode.', right: legend([{ label: 'Blocked', color: 'var(--s2)' }, { label: 'Flagged, allowed', color: 'var(--s4)' }]) })}<div class="chart" id="c-att"></div></div>
      </div>
      <div class="grid g-3 mt-4">
        <div class="card pad">${cardHead('Threat categories')}<div id="c-cat"></div></div>
        <div class="card pad">${cardHead('Who blocked it', { tip: 'Which layer made the blocking decision. Requests can be blocked by more than one.' })}<div id="c-by"></div></div>
        <div class="card pad">${cardHead('CRS vs ML agreement', { tip: 'How often the rule engine and the ML model agree. Disagreements are where analyst labels teach the model most.' })}<div id="c-agree"></div></div>
      </div>
      <div class="card mt-4"><div class="card-body" style="padding-bottom:0">${cardHead('Live events', { sub: 'Click an event for the full explanation, evidence and labelling', right: `<button class="btn sm ghost" id="pause">${icon('pause', 'sm')}Pause</button>` })}
        <div class="row wrap" style="gap:6px;margin-bottom:10px" id="chips"></div></div><div id="ev-t"></div></div>
      <div class="card pad mt-4">${cardHead('Most-triggered rules')}<div id="c-rules"></div></div>`;
    cleanups.push(bindSegmented(pane, (name, v) => { win = +v; setQuery({ tab, win: win === 86400 ? '' : win }); loadOverview(); }));
    const chips = pane.querySelector('#chips');
    let searchText = query.q || '';
    const drawChips = () => {
      const fl = [['all', 'All'], ['blocked', 'Blocked'], ['flagged', 'Flagged'], ['allowed-flagged', 'Flagged but allowed'], ['unlabelled', 'Flagged, unlabelled'], ['labelled', 'Labelled']];
      chips.innerHTML = fl.map(([k, l]) => `<button class="chip ${filter === k ? 'on' : ''}" data-filter="${k}">${l}</button>`).join('') +
        `<div class="input-icon right" style="width:260px">${icon('search')}<input class="input" id="ev-q" placeholder="Search URI, IP, user-agent, body…" aria-label="Search events" value="${esc(searchText)}"></div>`;
    };
    drawChips();
    const rows = () => events.filter((e) => filter === 'all' || (filter === 'blocked' && e.verdict === 'blocked') || (filter === 'flagged' && e.category)
      || (filter === 'allowed-flagged' && e.category && e.verdict !== 'blocked') || (filter === 'unlabelled' && e.category && !e.label) || (filter === 'labelled' && e.label));
    table = new DataTable(pane.querySelector('#ev-t'), {
      toolbar: false, pageSize: 15, rows, initialSort: { key: 'ts', dir: 'desc' },
      onRowClick: (e) => openLiveEvent(e.id, () => refreshEvents(true)),
      rowClass: (e) => (e._new ? 'new-row' : ''),
      columns: [
        { key: 'ts', label: 'Time', render: (e) => `<span class="nowrap" data-tip="${dt(e.ts * 1000, true)}">${timeAgo(e.ts * 1000)}</span>` },
        { key: 'verdict', label: 'Decision', render: VERDICT },
        { key: 'category', label: 'Threat', render: (e) => e.category ? `<b>${esc(e.category_label || CAT_LABEL[e.category] || e.category)}</b>` : '<span class="subtle">-</span>' },
        { key: 'severity', label: 'Severity', render: (e) => e.severity && e.severity !== 'info' ? sev(SEV[e.severity] || 'low') : '<span class="subtle">-</span>', sortValue: (e) => ['info', 'low', 'medium', 'high', 'critical'].indexOf(e.severity) },
        { key: 'uri', label: 'Request', render: (e) => `<span class="mono small truncate" style="display:inline-block;max-width:300px;vertical-align:bottom" title="${esc(e.method)} ${esc(e.uri)}">${esc(e.method)} ${esc(e.uri)}</span>` },
        { key: 'ip', label: 'Source', render: (e) => `<span class="mono">${esc(e.ip || '-')}</span>${e.tool ? ` ${badge(e.tool, 'outline')}` : ''}` },
        { key: 'crs_score', label: 'CRS', align: 'right', render: (e) => `<b class="num">${e.crs_score || 0}</b>` },
        { key: 'ml_score', label: 'ML', align: 'right', render: (e) => e.ml_score == null ? '<span class="subtle">-</span>' : `<b class="num" style="color:${e.ml_score >= 90 ? 'var(--critical-ink)' : e.ml_score >= 50 ? 'var(--warning-ink)' : 'inherit'}">${Math.round(e.ml_score)}</b>` },
        { key: 'label', label: 'Label', render: (e) => e.label ? badge(e.label === 'malicious' ? 'Malicious' : 'Benign', e.label === 'malicious' ? 'critical' : 'good') + (String(e.label_by || '').startsWith('auto') ? ' <span class="xs subtle" data-tip="Weak label from a strong CRS block">auto</span>' : '') : '<span class="subtle">-</span>' },
      ],
      empty: { title: 'No events yet', body: 'Send some traffic to the protected site, or run <code>python tools/attack_test.py</code> against it.', ic: 'activity' },
    });
    cleanups.push(on(pane, 'click', '[data-filter]', (e, b) => { filter = b.dataset.filter; setQuery({ tab, f: filter === 'all' ? '' : filter }); drawChips(); table.page = 0; table.refresh(); }));
    cleanups.push(on(pane, 'input', '#ev-q', debounce(() => { searchText = pane.querySelector('#ev-q').value; setQuery({ tab, f: filter === 'all' ? '' : filter, q: searchText.trim() }); refreshEvents(true); }, 300)));
    pane.querySelector('#pause').onclick = (ev) => { paused = !paused; ev.currentTarget.innerHTML = paused ? `${icon('play', 'sm')}Resume` : `${icon('pause', 'sm')}Pause`; };
    const chartOffs = [];
    async function loadOverview() {
      try {
        const o = await api.get(`overview?window=${win}`);
        const fs = pane.querySelector('#kpis');
        fs.innerHTML = [
          kpi({ label: 'Requests inspected', value: compact(o.requests), meta: `${fmt(o.unique_ips)} unique sources` }),
          kpi({ label: 'Blocked', value: compact(o.blocked), meta: o.requests ? `${((o.blocked / o.requests) * 100).toFixed(1)}% of traffic` : '' }),
          kpi({ label: 'Flagged but allowed', value: compact(o.flagged_allowed), meta: 'Review and label these', tip: 'Attack signals below the blocking threshold. These are the events that teach the model most.' }),
          kpi({ label: 'Analyst labels', value: fmt(o.labels.analyst), meta: `${fmt(o.labels.mal)} malicious · ${fmt(o.labels.ben)} benign (incl. auto)` }),
        ].join('');
        chartOffs.splice(0).forEach((f) => f());
        const xFmt = (t) => { const d = new Date(t); return win > 86400 ? d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }); };
        chartOffs.push(timeSeries(pane.querySelector('#c-req'), { data: o.series, series: [{ key: 'requests', label: 'Requests', color: 'var(--s1)' }], height: 200, xFmt }));
        chartOffs.push(barChart(pane.querySelector('#c-att'), { data: o.series.map((s) => ({ ...s, label: xFmt(s.t), tipLabel: new Date(s.t).toLocaleString() })), stacked: true, height: 200,
          series: [{ key: 'blocked', label: 'Blocked', color: 'var(--s2)' }, { key: 'flagged_allowed', label: 'Flagged, allowed', color: 'var(--s4)' }] }));
        pane.querySelector('#c-cat').innerHTML = o.categories.length ? hbarList(o.categories.slice(0, 8).map((c) => ({ label: c.label, value: c.count }))) : empty({ title: 'No attacks seen', ic: 'shield' });
        const by = Object.entries(o.blocked_by);
        pane.querySelector('#c-by').innerHTML = by.length ? hbarList(by.map(([k, v]) => ({ label: byLabel[k] || k, value: v })), { color: 'var(--s2)' }) : empty({ title: 'Nothing blocked yet', ic: 'ban' });
        const ag = o.agreement;
        pane.querySelector('#c-agree').innerHTML = (ag.both + ag['crs-only'] + ag['ml-only']) ? hbarList([
          { label: 'Both CRS and ML', value: ag.both }, { label: 'CRS only', value: ag['crs-only'] }, { label: 'ML only', value: ag['ml-only'] }], { color: 'var(--s3)' }) : empty({ title: 'No detections yet', ic: 'sparkle' });
        pane.querySelector('#c-rules').innerHTML = o.top_rules.length ? `<table class="dt"><thead><tr><th class="first">Rule</th><th>Message</th><th>Family</th><th class="r last">Hits</th></tr></thead><tbody>
          ${o.top_rules.map((r) => `<tr><td class="first mono">${r.id}</td><td>${esc(r.msg)}</td><td>${esc(CAT_LABEL[r.category] || r.category || '-')}</td><td class="r last num">${fmt(r.count)}</td></tr>`).join('')}</tbody></table>` : empty({ title: 'No rule matches yet', ic: 'rules' });
        pane.querySelector('#refreshed').textContent = `Updated ${new Date().toLocaleTimeString()}`;
      } catch (e) { toast(esc(e.message), 'critical'); }
    }
    async function refreshEvents(full) {
      const q = pane.querySelector('#ev-q')?.value.trim() || '';
      try {
        const since = !full && events.length ? `&since=${events[0].ts}` : '';
        const r = await api.get(`events?limit=${full ? 1000 : 200}${since}${q ? `&q=${encodeURIComponent(q)}` : ''}`);
        if (full || q) events = r.events;
        else if (r.events.length) { events.forEach((e) => (e._new = false)); r.events.forEach((e) => (e._new = true)); events = [...r.events, ...events].slice(0, 1500); }
        table.refresh();
      } catch (e) { /* transient */ }
    }
    cleanups.push(() => chartOffs.forEach((f) => f()));
    await Promise.all([loadOverview(), refreshEvents(true)]);
    if (query.ev) openLiveEvent(query.ev, () => refreshEvents(true));   // deep link: #/live?ev=<event id>
    let n = 0;
    timer = setInterval(() => { if (paused || document.hidden) return; refreshEvents(false); if (++n % 5 === 0) loadOverview(); }, 3000);
  }

  // ------------------------------------------------------------------ attackers
  async function attackers(pane) {
    pane.innerHTML = skeleton(5);
    const { attackers: list } = await api.get('attackers');
    pane.innerHTML = `<div class="card"><div class="card-body" style="padding-bottom:0">${cardHead('Attacker profiles', { sub: 'Sources with attack activity in the last 7 days, ranked by a risk score (volume, attack variety, attacks that got through, tooling, confirmed labels).' })}</div><div id="at"></div></div>`;
    const t = new DataTable(pane.querySelector('#at'), {
      rows: list, pageSize: 15, search: (a) => `${a.ip} ${a.tools.join(' ')} ${a.categories.map((c) => c.label).join(' ')}`, searchPlaceholder: 'Search IP, tool, category…',
      rowId: (a) => a.ip, initialSort: { key: 'risk', dir: 'desc' },
      expand: (a) => `<div class="grid g-2"><div><div class="section-title">Paths targeted</div>${a.paths.map((p) => `<div class="mono small">${esc(p)}</div>`).join('')}</div>
        <div><div class="section-title">Timeline</div><div class="small">First seen ${dt(a.first * 1000, true)}<br>Last seen ${dt(a.last * 1000, true)}</div>
        <a class="btn sm mt-3" href="#/live?f=all" data-ipfilter="${esc(a.ip)}">${icon('events', 'sm')}Show events</a></div></div>`,
      columns: [
        { key: 'risk', label: 'Risk', align: 'right', render: (a) => `<b class="num" style="color:${a.risk >= 70 ? 'var(--critical-ink)' : a.risk >= 40 ? 'var(--warning-ink)' : 'inherit'}">${a.risk}</b>` },
        { key: 'ip', label: 'Source IP', render: (a) => `<span class="mono">${esc(a.ip)}</span>${a.listed ? ` ${badge(a.listed === 'block' ? 'Blocklisted' : 'Allow-listed', a.listed === 'block' ? 'critical' : 'good')}` : ''}` },
        { key: 'events', label: 'Events', align: 'right', render: (a) => fmt(a.events) },
        { key: 'allowed', label: 'Got through', align: 'right', render: (a) => a.allowed ? `<b style="color:var(--warning-ink)">${a.allowed}</b>` : '0' },
        { key: 'categories', label: 'Attack types', sortable: false, render: (a) => a.categories.slice(0, 3).map((c) => badge(`${c.label} ${c.count}`, 'outline')).join(' ') },
        { key: 'tools', label: 'Tooling', sortable: false, render: (a) => a.tools.map((x) => badge(x, 'serious')).join(' ') || '<span class="subtle">browser-like</span>' },
        { key: 'last', label: 'Last seen', render: (a) => timeAgo(a.last * 1000) },
        { key: 'act', label: '', sortable: false, render: (a) => a.listed === 'block' ? `<button class="btn xs" data-unblock="${esc(a.ip)}">Unblock</button>` : `<button class="btn xs danger" data-block="${esc(a.ip)}">${icon('ban', 'sm')}Block</button>` },
      ],
      empty: { title: 'No attackers yet', body: 'Attack traffic will appear here once the edge sees it.', ic: 'target' },
    });
    cleanups.push(on(pane, 'click', '[data-block]', async (e, b) => { await blockIp(b.dataset.block); attackers(pane); }));
    cleanups.push(on(pane, 'click', '[data-unblock]', async (e, b) => { await api.del(`iplists/${b.dataset.unblock}`); toast(`${esc(b.dataset.unblock)} removed from the blocklist.`, 'good'); attackers(pane); }));
    cleanups.push(on(pane, 'click', '[data-ipfilter]', (e, b) => { e.preventDefault(); tab = 'monitor'; filter = 'all'; setQuery({ tab }); stop(); engineStatus().then((st) => { draw(st); setTimeout(() => { const i = root.querySelector('#ev-q'); if (i) { i.value = b.dataset.ipfilter; i.dispatchEvent(new Event('input', { bubbles: true })); } }, 400); }); }));
    return t;
  }

  async function campaigns(pane) {
    pane.innerHTML = skeleton(4);
    const { campaigns: list } = await api.get('campaigns');
    pane.innerHTML = list.length ? `<div class="col gap-3">${list.map((c) => `<div class="card pad">
        <div class="row between wrap"><div class="row">${badge(c.kind, c.kind.startsWith('multi') ? 'serious' : 'warning', 'target')}<b class="mono">${esc(c.ip)}</b>${c.tool ? badge(c.tool, 'outline') : ''}</div>
        <span class="small muted">${dt(c.start * 1000, true)} → ${dt(c.end * 1000, true)}</span></div>
        <p class="mt-2">${esc(c.summary)}</p>
        <div class="row wrap mt-2">${c.categories.map((x) => badge(x, 'outline')).join('')}<button class="btn xs right" data-camp="${esc(c.id)}">${icon('siren', 'sm')}Open incident</button><button class="btn xs danger" data-block="${esc(c.ip)}">${icon('ban', 'sm')}Block source</button></div></div>`).join('')}</div>`
      : `<div class="card">${empty({ title: 'No campaigns detected', body: 'A campaign is three or more attack requests from one source with gaps under 30 minutes.', ic: 'link' })}</div>`;
    cleanups.push(on(pane, 'click', '[data-block]', async (e, b) => { await blockIp(b.dataset.block); }));
    cleanups.push(on(pane, 'click', '[data-camp]', async (e, b) => {
      try { const r = await api.post('incidents', { campaign: b.dataset.camp }); location.hash = `#/incidents/${r.id}`; } catch (err) { toast(esc(err.message), 'critical'); }
    }));
  }

  async function anomalies(pane) {
    pane.innerHTML = skeleton(4);
    const { anomalies: list } = await api.get('anomalies');
    pane.innerHTML = `<div class="card pad">${cardHead('Traffic anomalies (last 6 hours)', { sub: 'Exponentially-weighted moving average per minute; flagged when a minute is more than 4 standard deviations above its baseline.' })}
      ${list.length ? `<div class="col gap-2">${list.map((a) => `<div class="row between" style="border-bottom:1px solid var(--border);padding:8px 0"><div class="row">${badge(a.metric, a.metric === 'attack rate' ? 'critical' : 'warning', 'activity')}<span>${esc(a.text)}</span></div><span class="small muted nowrap">${dt(a.ts * 1000, true)}</span></div>`).join('')}</div>`
        : empty({ title: 'No anomalies', body: 'Request and attack rates are within their normal range.', ic: 'activity' })}</div>`;
  }

  return () => stop();
}

async function blockIp(ip) {
  try {
    await api.post('iplists', { ip, list: 'block', reason: 'Blocked from Live Monitor', ttl_hours: 24 });
    toast(`${esc(ip)} blocked for 24 hours. The edge now rejects it before the WAF rules run.`, 'good');
  } catch (e) { toast(esc(e.message), 'critical'); }
}

/** Event drawer with the local explanation, evidence and labelling controls. */
export async function openLiveEvent(id, onChange) {
  let e;
  try { e = await api.get(`events/${encodeURIComponent(id)}`); } catch (err) { toast(esc(err.message), 'critical'); return; }
  const x = e.explanation || {};
  const frag = e.ml_detail?.fragments || [];
  const highlight = (text) => {
    let out = esc(text);
    frag.slice(0, 6).forEach((f) => { const t = esc(f.text); if (t.length >= 2) out = out.split(t).join(`<span class="hl">${t}</span>`); });
    return out;
  };
  const body = `
    <div class="row wrap" style="margin-bottom:14px">${e.verdict === 'blocked' ? badge('Blocked', 'critical', 'ban') : badge('Allowed', e.category ? 'warning' : 'good')}
      ${e.severity && e.severity !== 'info' ? sev(e.severity) : ''}${e.category ? badge(e.category_label || CAT_LABEL[e.category], 'outline') : ''}
      ${e.blocked_by ? badge('by ' + e.blocked_by.split('+').map((p) => byLabel[p] || p).join(' + '), 'info') : ''}
      ${e.label ? badge(`Labelled ${e.label}${String(e.label_by || '').startsWith('auto') ? ' (auto)' : ''}`, e.label === 'malicious' ? 'critical' : 'good') : ''}</div>
    <div class="ai-block">
      <div class="row between"><span class="ai-tag">${icon('sparkle', 'sm')}Local analysis: ML model + rule evidence (no LLM)</span>
        ${x.confidence != null ? `<span class="small muted" data-tip="Higher when the rule engine and the ML model agree">${x.agreement === 'both' ? 'CRS and ML agree' : x.agreement === 'crs-only' ? 'CRS only' : x.agreement === 'ml-only' ? 'ML only' : 'Neither flagged'}</span>` : ''}</div>
      <h3 style="font-size:16px;margin:10px 0 6px">${esc(x.headline || '')}</h3>
      <p class="small" style="line-height:1.6">${esc(x.summary || '')}</p>
      ${x.impact ? `<p class="small mt-2"><b>If it had succeeded:</b> ${esc(x.impact)}</p>` : ''}
      <p class="small mt-2"><b>Outcome:</b> ${esc(x.outcome || '')}</p>
      ${x.owasp || x.mitre ? `<div class="row wrap mt-2">${x.owasp ? badge(x.owasp, 'outline') : ''}${x.mitre ? `<a class="badge outline" href="https://attack.mitre.org/techniques/${esc(x.mitre.id)}/" target="_blank" rel="noopener">MITRE ${esc(x.mitre.id)} ${esc(x.mitre.name)}</a>` : ''}</div>` : ''}
      ${(x.recommendations || []).length ? `<div class="section-title mt-3">Recommended next steps</div><ul class="small" style="margin:0;padding-left:18px;line-height:1.7">${x.recommendations.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
    </div>
    <div class="section-title mt-4">Evidence</div>
    ${(x.evidence || []).length ? `<table class="dt"><thead><tr><th class="first">Source</th><th>Rule / model</th><th class="last">What matched</th></tr></thead><tbody>
      ${x.evidence.map((v) => `<tr><td class="first nowrap">${esc(v.source)}</td><td><span class="mono small">${esc(v.id ?? '')}</span><div class="small">${esc(v.text)}</div></td><td class="last mono small" style="overflow-wrap:anywhere">${esc(v.matched || '')}</td></tr>`).join('')}</tbody></table>` : '<p class="small muted">No rule or model evidence.</p>'}
    <div class="section-title mt-4">What the ML model saw ${help('The request after decoding (URL, double-URL, HTML entities, %u escapes) and lower-casing, with digits generalised to 0. Highlighted: fragments that pushed the score towards an attack class.')}</div>
    <div class="row wrap small" style="gap:14px;margin-bottom:6px"><span>Score <b class="num">${e.ml_score == null ? '-' : Math.round(e.ml_score)}</b>/100 (URL + headers, inline)</span>${e.ml_body_score != null ? `<span>With body <b class="num">${Math.round(e.ml_body_score)}</b>/100</span>` : ''}<span>Model <span class="mono">${esc(e.ml_version || '-')}</span></span></div>
    <div class="code" style="white-space:pre-wrap;overflow-wrap:anywhere">${highlight(e.ml_detail?.normalized || '')}</div>
    ${e.decoded && e.decoded.length > 1 ? `<div class="section-title mt-4">Decoding layers (${e.decoded.length - 1} applied, a common evasion signal)</div>${e.decoded.map((l, i) => `<div class="code small" style="margin-bottom:4px;white-space:pre-wrap;overflow-wrap:anywhere"><span class="subtle">${i === 0 ? 'raw' : 'layer ' + i}:</span> ${esc(l)}</div>`).join('')}` : ''}
    <div class="section-title mt-4">Request</div>
    <div class="code" style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(e.method)} ${esc(e.uri)}\n${Object.entries(e.headers || {}).map(([k, v]) => `${esc(k)}: ${esc(Array.isArray(v) ? v.join(', ') : v)}`).join('\n')}${e.body ? '\n\n' + esc(e.body) : ''}</div>
    <div class="small muted mt-2">Event ${esc(e.id)} · ${dt(e.ts * 1000, true)} · HTTP ${e.status ?? '-'} · ${e.related?.n || 0} requests from ${esc(e.ip)} in 24 h (${e.related?.b || 0} blocked)</div>`;
  const footer = `
    <div class="row wrap" style="gap:6px;width:100%">
      <span class="small muted">Label for training:</span>
      <select class="select" id="lab-cat" aria-label="Attack category" style="width:auto">${LABEL_CATS.map((c) => `<option value="${c}" ${(e.label_category || e.category || e.ml_class) === c ? 'selected' : ''}>${esc(CAT_LABEL[c])}</option>`).join('')}</select>
      <button class="btn danger sm" data-label="malicious">${icon('alert', 'sm')}Malicious</button>
      <button class="btn sm" data-label="benign">${icon('checkCircle', 'sm')}Benign (false positive)</button>
      ${e.label ? '<button class="btn ghost sm" data-label="">Clear label</button>' : ''}
      <button class="btn sm right" data-incident>${icon('siren', 'sm')}Open incident</button>
      <button class="btn sm" data-blockip>${icon('ban', 'sm')}Block ${esc(e.ip)}</button>
    </div>`;
  const { el, close } = openDrawer({ title: esc(x.headline || 'Event'), sub: `${esc(e.method)} ${esc((e.uri || '').slice(0, 90))}`, body, footer, width: 760 });
  on(el, 'click', '[data-label]', async (ev, b) => {
    const label = b.dataset.label || null;
    try {
      const r = await api.post(`events/${encodeURIComponent(e.id)}/label`, { label, category: label === 'malicious' ? el.querySelector('#lab-cat').value : null });
      const sug = r.suggestions || [];
      toast(label ? `Labelled <b>${label}</b>. It will be used in the next training run.${sug.length ? ` Created ${sug.length} suggestion${sug.length > 1 ? 's' : ''} for review.` : ''}` : 'Label cleared.', 'good',
        sug.length ? { action: { label: 'Review suggestion', onClick: () => { location.hash = '#/learning?tab=suggestions'; } } } : {});
      close();
      onChange?.();
    } catch (err) { toast(esc(err.message), 'critical'); }
  });
  on(el, 'click', '[data-blockip]', async () => { await blockIp(e.ip); });
  on(el, 'click', '[data-incident]', async () => {
    try {
      const rel = await api.get(`events?ip=${encodeURIComponent(e.ip)}&flagged=1&limit=500`);
      const ids = [...new Set([e.id, ...rel.events.map((x) => x.id)])];
      const r = await api.post('incidents', { title: `${x.category_label || 'Suspicious activity'} from ${e.ip}`, events: ids });
      close();
      location.hash = `#/incidents/${r.id}`;
    } catch (err) { toast(esc(err.message), 'critical'); }
  });
}
