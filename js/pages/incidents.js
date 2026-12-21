// Incidents: real events grouped into incidents (usually from detected campaigns) with a response workflow.

import { api, engineStatus, notConnected, CAT_LABEL } from '../core/api.js';
import { esc, fmt, dt, timeAgo, download, on } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, kpi, cardHead, badge, sev, empty, skeleton, toast, confirmDialog, DataTable } from '../ui/components.js';
import { navigate } from '../core/router.js';

const STATUS = { new: ['New', 'critical'], investigating: ['Investigating', 'warning'], contained: ['Contained', 'info'], resolved: ['Resolved', 'good'] };
const ORDER = ['new', 'investigating', 'contained', 'resolved'];
const statusBadge = (s) => badge(STATUS[s]?.[0] || s, STATUS[s]?.[1] || '');

export function render(root, { params }) {
  root.innerHTML = `<div id="ip">${skeleton(6)}</div>`;
  const host = root.querySelector('#ip');
  const offs = [];
  engineStatus(true).then((st) => {
    if (!st) { host.innerHTML = pageHead({ title: 'Incidents' }) + notConnected('Incidents'); return; }
    (params.id ? detail(params.id) : list()).catch((e) => { host.innerHTML = `<div class="card">${empty({ title: 'Could not load incidents', body: esc(e.message), ic: 'alert' })}</div>`; });
  });

  async function list() {
    const d = await api.get('incidents');
    offs.splice(0).forEach((f) => f());
    const by = (s) => d.incidents.filter((i) => i.status === s).length;
    host.innerHTML = `${pageHead({ title: 'Incidents', sub: 'Related attack events grouped for investigation and response. Open them from detected campaigns or from any event in the Live Monitor.' })}
      <div class="grid g-4">${kpi({ label: 'New', value: fmt(by('new')) })}${kpi({ label: 'Investigating', value: fmt(by('investigating')) })}${kpi({ label: 'Contained', value: fmt(by('contained')) })}${kpi({ label: 'Resolved', value: fmt(by('resolved')) })}</div>
      <div class="card mt-4"><div class="card-body" style="padding-bottom:0">${cardHead('Incidents')}</div><div id="inc-t"></div></div>
      <div class="card pad mt-4">${cardHead('Suggested from detected campaigns', { sub: 'Bursts of 3+ attack requests from one source in the last 7 days that are not yet an incident. Ranked by how many got through, attack variety and tooling.' })}
        ${d.suggested.length ? `<div class="col gap-3">${d.suggested.map((c) => `<div class="row between wrap" style="border-bottom:1px solid var(--border);padding:10px 0;gap:10px">
          <div class="grow" style="min-width:300px"><div class="row" style="gap:8px">${badge(`Priority ${c.priority}`, c.events - c.blocked > 0 ? 'critical' : 'warning')}<b class="mono">${esc(c.ip)}</b>${c.tool ? badge(c.tool, 'outline') : ''}</div>
            <div class="small mt-2">${esc(c.summary)}</div><div class="xs subtle mt-2">${dt(c.start * 1000, true)} → ${dt(c.end * 1000, true)}</div></div>
          <button class="btn sm primary" data-camp="${esc(c.id)}">${icon('plus', 'sm')}Open incident</button></div>`).join('')}</div>`
          : empty({ title: 'No new campaigns', body: 'Every detected campaign is already an incident, or nothing has been detected.', ic: 'checkCircle' })}</div>`;
    new DataTable(host.querySelector('#inc-t'), {
      rows: d.incidents, pageSize: 15, initialSort: { key: 'updated', dir: 'desc' }, search: (i) => `${i.id} ${i.title} ${i.assignee}`, searchPlaceholder: 'Search incidents…',
      onRowClick: (i) => navigate(`incidents/${i.id}`),
      columns: [
        { key: 'id', label: 'ID', render: (i) => `<span class="mono">${esc(i.id)}</span>` },
        { key: 'title', label: 'Title', render: (i) => `<b>${esc(i.title)}</b>` },
        { key: 'severity', label: 'Severity', render: (i) => sev(i.severity), sortValue: (i) => ['info', 'low', 'medium', 'high', 'critical'].indexOf(i.severity) },
        { key: 'status', label: 'Status', render: (i) => statusBadge(i.status), sortValue: (i) => ORDER.indexOf(i.status) },
        { key: 'n', label: 'Events', align: 'right', render: (i) => fmt(i.n) },
        { key: 'assignee', label: 'Assignee', render: (i) => esc(i.assignee || '-') },
        { key: 'updated', label: 'Updated', render: (i) => timeAgo(i.updated * 1000) },
      ],
      empty: { title: 'No incidents yet', body: 'Open one from a suggested campaign below, or from an event in the Live Monitor.', ic: 'siren' },
    });
    offs.push(on(host, 'click', '[data-camp]', async (e, b) => {
      b.disabled = true;
      try { const r = await api.post('incidents', { campaign: b.dataset.camp }); navigate(`incidents/${r.id}`); } catch (err) { toast(esc(err.message), 'critical'); b.disabled = false; }
    }));
  }

  async function detail(id) {
    const i = await api.get(`incidents/${encodeURIComponent(id)}`);
    offs.splice(0).forEach((f) => f());
    const idx = ORDER.indexOf(i.status);
    const nextS = ORDER[idx + 1];
    const openIps = i.ips.filter((x) => x.listed !== 'block');
    host.innerHTML = `${pageHead({ title: i.title, crumbs: [{ label: 'Incidents', href: '#/incidents' }, { label: i.id }],
        actions: `<button class="btn" id="md">${icon('download', 'sm')}Export report</button>${nextS ? `<button class="btn primary" data-status="${nextS}">Move to ${STATUS[nextS][0]}</button>` : `<button class="btn" data-status="investigating">Reopen</button>`}` })}
      <div class="card pad"><div class="row wrap between" style="gap:16px">
        <div class="row" style="gap:6px">${ORDER.map((s, k) => `<button class="chip ${k <= idx ? 'on' : ''}" data-status="${s}" ${s === i.status ? 'aria-current="step"' : ''}>${k < idx ? icon('check', 'sm') : ''}${STATUS[s][0]}</button>${k < 3 ? icon('chevR', 'sm') : ''}`).join('')}</div>
        <div class="row" style="gap:8px">${sev(i.severity)}<span class="small muted">Assignee</span><input class="input" id="asg" style="width:180px" value="${esc(i.assignee || '')}" placeholder="Name"><button class="btn sm" id="asg-save">Save</button></div></div></div>
      <div class="grid g-2 mt-4">
        <div class="col gap-3">
          <div class="ai-block"><div class="row between"><span class="ai-tag">${icon('sparkle', 'sm')}Waymark summary: local analysis of the linked events (no LLM)</span></div><p class="small mt-2" style="line-height:1.7">${esc(i.summary)}</p></div>
          <div class="grid g-3">${[['Events', i.stats.events], ['Blocked', i.stats.blocked], ['Reached the app', i.stats.through]].map(([l, v], k) => `<div class="card pad"><div class="mini-stat"><span>${l}</span><b class="num" style="${k === 2 && v ? 'color:var(--critical-ink)' : ''}">${fmt(v)}</b></div></div>`).join('')}</div>
          <div class="card pad">${cardHead('Response actions')}
            <div class="col gap-2">${i.ips.map((x) => `<div class="row between"><span class="mono">${esc(x.ip)}</span>${x.listed === 'block' ? badge('Blocked at edge', 'good', 'check') : `<button class="btn xs danger" data-block="${esc(x.ip)}">${icon('ban', 'sm')}Block 24 h</button>`}</div>`).join('')}</div>
            ${openIps.length > 1 ? `<button class="btn sm danger mt-3" id="block-all">${icon('ban', 'sm')}Block all ${openIps.length} sources</button>` : ''}
            <div class="row wrap mt-3" style="gap:8px"><a class="btn sm" href="#/live?q=${encodeURIComponent(i.ips[0]?.ip || '')}">${icon('events', 'sm')}All traffic from ${esc(i.ips[0]?.ip || '')}</a><a class="btn sm" href="#/rules/new">${icon('rules', 'sm')}Write a rule</a></div></div>
          ${i.mitre.length ? `<div class="card pad">${cardHead('MITRE ATT&CK')}<div class="row wrap" style="gap:6px">${i.mitre.map(([mid, name]) => `<a class="badge outline" href="https://attack.mitre.org/techniques/${esc(mid)}/" target="_blank" rel="noopener">${esc(mid)} ${esc(name)}</a>`).join('')}</div></div>` : ''}
        </div>
        <div class="card pad">${cardHead('Timeline')}
          <div class="timeline">${i.timeline.map((t) => `<div class="tl-item" style="padding:8px 0;border-bottom:1px solid var(--border)"><div class="row between"><span class="small">${badge(t.kind, t.kind === 'action' ? 'critical' : t.kind === 'status' ? 'info' : '')} <b>${esc(t.actor)}</b></span><span class="xs subtle">${dt(t.ts * 1000, true)}</span></div><div class="small mt-2" style="white-space:pre-wrap">${esc(t.text)}</div></div>`).join('')}</div>
          <div class="field mt-3"><label for="note">Add a note</label><textarea class="textarea" id="note" rows="3" placeholder="Findings, decisions, next steps…"></textarea></div><button class="btn sm mt-2" id="note-save">Add note</button></div>
      </div>
      <div class="card mt-4"><div class="card-body" style="padding-bottom:0">${cardHead('Linked events', { sub: 'Click an event for its full explanation.' })}</div><div id="ev-t"></div></div>`;
    new DataTable(host.querySelector('#ev-t'), {
      rows: i.events, pageSize: 12, toolbar: false, initialSort: { key: 'ts', dir: 'desc' },
      onRowClick: async (e) => { const m = await import('./live.js'); m.openLiveEvent(e.id, () => detail(id)); },
      columns: [
        { key: 'ts', label: 'Time', render: (e) => `<span class="nowrap">${dt(e.ts * 1000, true)}</span>` },
        { key: 'verdict', label: 'Decision', render: (e) => e.verdict === 'blocked' ? badge('Blocked', 'critical') : badge('Reached app', 'warning') },
        { key: 'category', label: 'Type', render: (e) => esc(e.category_label || CAT_LABEL[e.category] || '-') },
        { key: 'uri', label: 'Request', render: (e) => `<span class="mono small truncate" style="display:inline-block;max-width:340px">${esc(e.method)} ${esc(e.uri)}</span>` },
        { key: 'ip', label: 'Source', render: (e) => `<span class="mono">${esc(e.ip)}</span>` },
        { key: 'label', label: 'Label', render: (e) => e.label ? badge(e.label, e.label === 'malicious' ? 'critical' : 'good') : '-' },
      ],
    });
    const update = async (b) => { try { await api.post(`incidents/${id}`, b); await detail(id); } catch (e) { toast(esc(e.message), 'critical'); } };
    offs.push(on(host, 'click', '[data-status]', async (e, b) => {
      const s = b.dataset.status;
      if (s === i.status) return;
      if (s === 'resolved' && i.stats.through && !(await confirmDialog({ title: 'Resolve this incident?', confirmLabel: 'Resolve', body: `${i.stats.through} attack request${i.stats.through > 1 ? 's' : ''} reached the application. Make sure they were reviewed before closing.` }))) return;
      update({ status: s });
    }));
    host.querySelector('#asg-save').onclick = () => update({ assignee: host.querySelector('#asg').value.trim() });
    host.querySelector('#note-save').onclick = () => { const n = host.querySelector('#note').value.trim(); if (n) update({ note: n }); };
    const block = async (ips) => { try { const r = await api.post(`incidents/${id}/block`, { ips, hours: 24 }); toast(`Blocked ${esc(r.blocked.join(', '))} at the edge for 24 hours.`, 'good'); await detail(id); } catch (e) { toast(esc(e.message), 'critical'); } };
    offs.push(on(host, 'click', '[data-block]', (e, b) => block([b.dataset.block])));
    host.querySelector('#block-all')?.addEventListener('click', () => block(openIps.map((x) => x.ip)));
    host.querySelector('#md').onclick = () => {
      const md = [`# ${i.id}: ${i.title}`, '', `- Status: ${STATUS[i.status][0]}`, `- Severity: ${i.severity}`, `- Assignee: ${i.assignee || '-'}`,
        `- Period: ${i.stats.first ? dt(i.stats.first * 1000, true) : '-'} to ${i.stats.last ? dt(i.stats.last * 1000, true) : '-'}`,
        `- Events: ${i.stats.events} (${i.stats.blocked} blocked, ${i.stats.through} reached the application)`, `- Sources: ${i.ips.map((x) => x.ip + (x.listed === 'block' ? ' (blocked)' : '')).join(', ')}`,
        `- MITRE ATT&CK: ${i.mitre.map(([a, b]) => `${a} ${b}`).join('; ') || '-'}`, '', '## Summary', '', i.summary, '', '## Timeline', '',
        ...i.timeline.map((t) => `- ${dt(t.ts * 1000, true)}: **${t.actor}** (${t.kind}): ${t.text.replace(/\n/g, ' ')}`), '', '## Events', '',
        '| Time | Decision | Type | Request | Source |', '|---|---|---|---|---|',
        ...i.events.map((e) => `| ${dt(e.ts * 1000, true)} | ${e.verdict} | ${CAT_LABEL[e.category] || '-'} | \`${(e.method + ' ' + e.uri).replace(/[|`]/g, ' ').slice(0, 120)}\` | ${e.ip} |`)].join('\n');
      download(`${i.id}.md`, md, 'text/markdown');
    };
  }

  return () => offs.forEach((f) => f());
}
