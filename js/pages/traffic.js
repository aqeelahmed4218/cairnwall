// Traffic Analytics: real breakdowns of everything the edge inspected.

import { api, engineStatus, notConnected } from '../core/api.js';
import { esc, fmt, compact, timeAgo } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, kpi, cardHead, empty, skeleton, hbarList, segmented, bindSegmented, toast, DataTable } from '../ui/components.js';
import { barChart, legend } from '../ui/charts.js';
import { setQuery, navigate } from '../core/router.js';

export function render(root, { query }) {
  let win = ['3600', '86400', '604800'].includes(query.win) ? +query.win : 86400;
  const offs = [];
  root.innerHTML = `${pageHead({ title: 'Traffic Analytics', sub: 'Everything the edge inspected, broken down by decision, response, path, client and user agent.' })}<div id="tr">${skeleton(6)}</div>`;
  const host = root.querySelector('#tr');

  async function load() {
    const st = await engineStatus(true);
    if (!st) { host.innerHTML = notConnected('Traffic Analytics'); return; }
    let t;
    try { t = await api.get(`traffic?window=${win}`); } catch (e) { host.innerHTML = `<div class="card">${empty({ title: 'Could not load traffic', body: esc(e.message), ic: 'alert' })}</div>`; return; }
    offs.splice(0).forEach((f) => f());
    const blocked = t.series.reduce((s, x) => s + x.blocked, 0);
    const xFmt = (ms) => { const d = new Date(ms); return win > 86400 ? d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }); };
    const scored = t.ml_histogram.reduce((s, x) => s + x.count, 0);
    host.innerHTML = `
      <div class="row between wrap" style="margin-bottom:12px">${segmented('win', [{ value: '3600', label: '1 hour' }, { value: '86400', label: '24 hours' }, { value: '604800', label: '7 days' }], String(win))}<button class="btn sm ghost" id="tr-refresh">${icon('refresh', 'sm')}Refresh</button></div>
      <div class="grid g-4">
        ${kpi({ label: 'Requests', value: compact(t.requests), meta: `${t.hosts.length} host${t.hosts.length === 1 ? '' : 's'}` })}
        ${kpi({ label: 'Blocked', value: compact(blocked), meta: t.requests ? `${((blocked / t.requests) * 100).toFixed(1)}%` : '' })}
        ${kpi({ label: 'Distinct clients', value: t.clients.length >= 25 ? '25+' : fmt(t.clients.length) })}
        ${kpi({ label: 'Distinct paths', value: t.paths.length >= 25 ? '25+' : fmt(t.paths.length) })}
      </div>
      <div class="card pad mt-4">${cardHead('Requests by decision', { right: legend([{ label: 'Allowed', color: 'var(--s1)' }, { label: 'Blocked', color: 'var(--s2)' }]) })}<div class="chart" id="c-dec"></div></div>
      <div class="grid g-3 mt-4">
        <div class="card pad">${cardHead('Response status', { tip: '4xx includes requests blocked by the WAF (403).' })}${t.status.length ? hbarList(t.status.map((x) => ({ label: x.key, value: x.count }))) : empty({ title: 'No data', ic: 'activity' })}</div>
        <div class="card pad">${cardHead('Methods')}${t.methods.length ? hbarList(t.methods.map((x) => ({ label: x.key, value: x.count })), { color: 'var(--s3)' }) : empty({ title: 'No data', ic: 'activity' })}</div>
        <div class="card pad">${cardHead('User agents', { tip: 'Browser family, or the tool name when a known scanner or HTTP library is detected.' })}${t.agents.length ? hbarList(t.agents.map((x) => ({ label: x.key, value: x.count })), { color: 'var(--s4)' }) : empty({ title: 'No data', ic: 'activity' })}</div>
      </div>
      <div class="card pad mt-4">${cardHead('ML score distribution', { sub: `${fmt(scored)} scored requests. Most legitimate traffic should sit near 0 and attacks near 100; a hump in the middle shows uncertain traffic worth labelling.` })}<div class="chart" id="c-ml"></div></div>
      <div class="grid g-2 mt-4">
        <div class="card"><div class="card-body" style="padding-bottom:0">${cardHead('Top paths')}</div><div id="t-paths"></div></div>
        <div class="card"><div class="card-body" style="padding-bottom:0">${cardHead('Top clients')}</div><div id="t-clients"></div></div>
      </div>`;
    offs.push(bindSegmented(host, (n, v) => { win = +v; setQuery({ win: win === 86400 ? '' : win }); load(); }));
    host.querySelector('#tr-refresh').onclick = () => load();
    offs.push(barChart(host.querySelector('#c-dec'), { data: t.series.map((s) => ({ ...s, label: xFmt(s.t), tipLabel: new Date(s.t).toLocaleString() })), stacked: true, height: 220,
      series: [{ key: 'allowed', label: 'Allowed', color: 'var(--s1)' }, { key: 'blocked', label: 'Blocked', color: 'var(--s2)' }] }));
    offs.push(barChart(host.querySelector('#c-ml'), { data: t.ml_histogram.map((x) => ({ label: x.bucket, count: x.count })), height: 180, series: [{ key: 'count', label: 'Requests', color: 'var(--s5)' }] }));
    new DataTable(host.querySelector('#t-paths'), { toolbar: false, pageSize: 10, rows: t.paths, rowId: (r) => r.path, initialSort: { key: 'requests', dir: 'desc' },
      onRowClick: (r) => navigate('live', { q: r.path }),
      columns: [{ key: 'path', label: 'Path', render: (r) => `<span class="mono small truncate" style="display:inline-block;max-width:260px">${esc(r.path)}</span>` },
        { key: 'requests', label: 'Requests', align: 'right', render: (r) => fmt(r.requests) }, { key: 'attacks', label: 'Attacks', align: 'right', render: (r) => r.attacks ? `<b style="color:var(--warning-ink)">${fmt(r.attacks)}</b>` : '0' },
        { key: 'blocked', label: 'Blocked', align: 'right', render: (r) => fmt(r.blocked) }] });
    new DataTable(host.querySelector('#t-clients'), { toolbar: false, pageSize: 10, rows: t.clients, rowId: (r) => r.ip, initialSort: { key: 'requests', dir: 'desc' },
      onRowClick: (r) => navigate('live', { q: r.ip }),
      columns: [{ key: 'ip', label: 'Client IP', render: (r) => `<span class="mono">${esc(r.ip)}</span>` }, { key: 'requests', label: 'Requests', align: 'right', render: (r) => fmt(r.requests) },
        { key: 'attacks', label: 'Attacks', align: 'right', render: (r) => r.attacks ? `<b style="color:var(--warning-ink)">${fmt(r.attacks)}</b>` : '0' }, { key: 'blocked', label: 'Blocked', align: 'right', render: (r) => fmt(r.blocked) },
        { key: 'last', label: 'Last seen', render: (r) => timeAgo(r.last * 1000) }] });
  }

  load().catch((e) => toast(esc(e.message), 'critical'));
  return () => offs.forEach((f) => f());
}
