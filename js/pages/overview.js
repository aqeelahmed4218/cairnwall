// Overview: real summary of protection, recent attacks and items waiting for review.

import { api, engineStatus, notConnected, CAT_LABEL } from '../core/api.js';
import { esc, fmt, compact, timeAgo } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, kpi, cardHead, badge, sev, empty, skeleton, hbarList, toast } from '../ui/components.js';
import { timeSeries, legend } from '../ui/charts.js';

export function render(root) {
  root.innerHTML = `${pageHead({ title: 'Overview', sub: 'What the Cairnwall WAF has seen and done in the last 24 hours.', actions: `<a class="btn" href="#/reports">${icon('report', 'sm')}Report</a><a class="btn primary" href="#/live">${icon('activity', 'sm')}Live Monitor</a>` })}<div id="ov">${skeleton(6)}</div>`;
  const host = root.querySelector('#ov');
  const offs = [];
  let timer = null;

  async function load() {
    const st = await engineStatus(true);
    if (!st) { host.innerHTML = notConnected('The Overview'); return; }
    let o, h, sug, mdl, evs;
    try {
      [o, h, sug, mdl, evs] = await Promise.all([api.get('overview?window=86400'), api.get('health'), api.get('suggestions'), api.get('model'), api.get('events?limit=8&verdict=blocked')]);
    } catch (e) { host.innerHTML = `<div class="card">${empty({ title: 'Could not load data', body: esc(e.message), ic: 'alert' })}</div>`; return; }
    const s = st.settings;
    const pendingSug = sug.suggestions.filter((x) => x.status === 'pending');
    const cands = mdl.versions.filter((v) => v.status === 'candidate');
    const flagged = await api.get('events?limit=200&flagged=1&label=none').then((r) => r.events.filter((e) => e.verdict !== 'blocked')).catch(() => []);
    const toneOf = { good: 'good', warning: 'warning', critical: 'critical' };
    offs.splice(0).forEach((f) => f());
    host.innerHTML = `
      <div class="card pad" style="margin-bottom:16px"><div class="row wrap between" style="gap:16px">
        <div class="row" style="gap:12px">${badge(h.status === 'good' ? 'All systems operational' : h.status === 'warning' ? 'Needs attention' : 'Protection impaired', toneOf[h.status], h.status === 'good' ? 'checkCircle' : 'alert')}
          <span class="small muted">${h.components.filter((c) => c.status !== 'good').map((c) => esc(c.name)).join(', ') || 'Edge, Coraza, CRS, ML model, audit pipeline and upstream are healthy.'}</span></div>
        <div class="row wrap small" style="gap:18px"><span>Engine <b>${esc(s.engine_mode)}</b></span><span>Paranoia <b>PL${s.paranoia}</b></span><span>Threshold <b>${s.inbound_threshold}</b></span><span>ML <b>${esc(s.ml_mode)}</b> ≥ ${s.ml_threshold}</span><span>Model <b class="mono">${esc(st.model.version || '-')}</b></span><a href="#/engine">Change</a></div></div></div>
      <div class="grid g-4">
        ${kpi({ label: 'Requests inspected (24 h)', value: compact(o.requests), meta: `${fmt(o.unique_ips)} unique sources · ${fmt(h.rate_per_min)}/min now` })}
        ${kpi({ label: 'Attacks blocked', value: compact(o.blocked), meta: o.requests ? `${((o.blocked / o.requests) * 100).toFixed(1)}% of requests` : 'no traffic yet' })}
        ${kpi({ label: 'Flagged but allowed', value: compact(o.flagged_allowed), meta: 'Signals below the blocking threshold' })}
        ${kpi({ label: 'Waiting for you', value: fmt(pendingSug.length + cands.length + flagged.length), meta: `${pendingSug.length} suggestions · ${cands.length} models · ${flagged.length} to label` })}
      </div>
      <div class="grid g-2 mt-4">
        <div class="card pad">${cardHead('Traffic and blocks, last 24 hours', { right: legend([{ label: 'Requests', color: 'var(--s1)' }, { label: 'Blocked', color: 'var(--s2)' }], { line: true }) })}<div class="chart" id="ov-ts"></div></div>
        <div class="card pad">${cardHead('Attack types (24 h)', { right: '<a class="small" href="#/live">Details</a>' })}${o.categories.length ? hbarList(o.categories.slice(0, 7).map((c) => ({ label: c.label, value: c.count }))) : empty({ title: 'No attacks seen', body: 'Nothing malicious in the last 24 hours.', ic: 'shield' })}</div>
      </div>
      <div class="grid g-2 mt-4">
        <div class="card"><div class="card-body" style="padding-bottom:0">${cardHead('Latest blocked attacks', { right: '<a class="small" href="#/live?f=blocked">All</a>' })}</div>
          ${evs.events.length ? `<table class="dt"><tbody>${evs.events.map((e) => `<tr class="clickable" data-ev="${esc(e.id)}"><td class="first nowrap small">${timeAgo(e.ts * 1000)}</td><td>${e.severity && e.severity !== 'info' ? sev(e.severity) : ''}</td><td><b>${esc(e.category_label || CAT_LABEL[e.category] || 'Attack')}</b><div class="mono xs subtle truncate" style="max-width:320px">${esc(e.method)} ${esc(e.uri)}</div></td><td class="last mono small">${esc(e.ip)}</td></tr>`).join('')}</tbody></table>`
            : `<div class="card-body">${empty({ title: 'Nothing blocked yet', ic: 'ban' })}</div>`}</div>
        <div class="card"><div class="card-body">${cardHead('Waiting for your review')}
          ${pendingSug.length + cands.length + flagged.length ? `<div class="col gap-3">
            ${pendingSug.slice(0, 4).map((x) => `<a class="row between" href="#/learning?tab=suggestions" style="text-decoration:none;color:inherit"><span class="row">${badge(x.kind === 'rule' ? 'Rule' : 'Exclusion', x.kind === 'rule' ? 'critical' : 'good')}<span class="small">${esc(x.title)}</span></span>${icon('chevR', 'sm')}</a>`).join('')}
            ${cands.slice(0, 3).map((v) => `<a class="row between" href="#/learning" style="text-decoration:none;color:inherit"><span class="row">${badge('Model', 'info')}<span class="small">Candidate <span class="mono">${esc(v.version)}</span>: gate ${v.info?.gate?.passed ? 'passed' : 'failed'}</span></span>${icon('chevR', 'sm')}</a>`).join('')}
            ${flagged.length ? `<a class="row between" href="#/live?f=unlabelled" style="text-decoration:none;color:inherit"><span class="row">${badge('Label', 'warning')}<span class="small">${flagged.length} flagged request${flagged.length > 1 ? 's' : ''} got through. Review and label ${flagged.length > 1 ? 'them' : 'it'}.</span></span>${icon('chevR', 'sm')}</a>` : ''}</div>`
            : empty({ title: 'Nothing to review', body: 'No pending suggestions, candidate models or unlabelled attacks.', ic: 'checkCircle' })}</div></div>
      </div>`;
    offs.push(timeSeries(host.querySelector('#ov-ts'), { data: o.series, height: 210, series: [{ key: 'requests', label: 'Requests', color: 'var(--s1)' }, { key: 'blocked', label: 'Blocked', color: 'var(--s2)' }] }));
    host.querySelectorAll('[data-ev]').forEach((tr) => tr.addEventListener('click', async () => { const m = await import('./live.js'); m.openLiveEvent(tr.dataset.ev, load); }));
  }

  load().catch((e) => toast(esc(e.message), 'critical'));
  timer = setInterval(() => { if (!document.hidden && !document.querySelector('.drawer')) load().catch(() => {}); }, 30000);
  return () => { clearInterval(timer); offs.forEach((f) => f()); };
}
