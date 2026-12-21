// Posture & OWASP: score from real configuration, model quality and traffic; honest OWASP Top 10 coverage.

import { api, engineStatus, notConnected } from '../core/api.js';
import { esc, fmt } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, cardHead, badge, empty, skeleton, progress, segmented, bindSegmented, toast } from '../ui/components.js';
import { scoreRing } from '../ui/charts.js';

const COV = { full: ['Covered', 'good'], partial: ['Partial', 'warning'], none: ['Not a WAF function', ''] };

export function render(root) {
  let win = 604800;
  const offs = [];
  root.innerHTML = `${pageHead({ title: 'Posture & OWASP', sub: 'How well this deployment is protecting you right now, computed from its real configuration, model quality and recorded traffic.' })}<div id="ps">${skeleton(6)}</div>`;
  const host = root.querySelector('#ps');

  async function load() {
    const st = await engineStatus(true);
    if (!st) { host.innerHTML = notConnected('Posture & OWASP'); return; }
    let p;
    try { p = await api.get(`posture?window=${win}`); } catch (e) { host.innerHTML = `<div class="card">${empty({ title: 'Could not compute posture', body: esc(e.message), ic: 'alert' })}</div>`; return; }
    offs.splice(0).forEach((f) => f());
    host.innerHTML = `
      <div class="grid g-2">
        <div class="card pad row" style="gap:24px;align-items:center">${scoreRing(p.score, { size: 160, label: 'Posture score' })}
          <div><div class="mini-stat"><span>Rating</span><b style="font-size:24px">${esc(p.grade)}</b></div>
            <p class="small muted mt-2" style="max-width:340px">The sum of eight factors below. Each one reads a real setting or measurement and says how to improve it. Recomputed every time you open this page.</p></div></div>
        <div class="card pad">${cardHead('Fix first')}${p.factors.filter((f) => f.score < f.max).sort((a, b) => (a.score / a.max) - (b.score / b.max)).slice(0, 4).map((f) => `<a class="row between" href="${esc(f.link)}" style="text-decoration:none;color:inherit;padding:6px 0;border-bottom:1px solid var(--border)"><span class="small"><b>${esc(f.name)}</b>: ${esc(f.advice)}</span>${icon('chevR', 'sm')}</a>`).join('') || empty({ title: 'Nothing to fix', body: 'Every factor is at its maximum.', ic: 'checkCircle' })}</div>
      </div>
      <div class="card pad mt-4">${cardHead('Score factors')}
        ${p.factors.map((f) => `<div class="row" style="gap:14px;padding:8px 0;border-bottom:1px solid var(--border)"><div style="width:200px"><b class="small">${esc(f.name)}</b><div class="xs subtle">${esc(f.detail)}</div></div>
          <div class="grow">${progress((f.score / f.max) * 100, f.score / f.max >= 0.8 ? 'good' : f.score / f.max >= 0.5 ? 'warning' : 'critical')}</div><b class="num small" style="width:52px;text-align:right">${f.score}/${f.max}</b><a class="btn xs" href="${esc(f.link)}">Go</a></div>`).join('')}</div>
      <div class="row between wrap mt-4"><h3 style="margin:0">OWASP Top 10 (2021) coverage</h3>${segmented('pw', [{ value: '86400', label: '24 hours' }, { value: '604800', label: '7 days' }, { value: '2592000', label: '30 days' }], String(win))}</div>
      <div class="card mt-3"><table class="dt"><thead><tr><th class="first">Risk</th><th>Coverage</th><th>How this deployment covers it</th><th class="r">Blocked</th><th class="r last">Reached app</th></tr></thead><tbody>
        ${p.owasp.map((o) => `<tr><td class="first"><b class="mono small">${esc(o.id)}</b><div class="small">${esc(o.name)}</div></td><td>${badge(COV[o.coverage][0], COV[o.coverage][1])}</td>
          <td class="small" style="max-width:520px">${esc(o.how)}</td><td class="r num">${o.categories.length ? fmt(o.blocked) : '-'}</td><td class="r num last" style="${o.allowed ? 'color:var(--warning-ink);font-weight:600' : ''}">${o.categories.length ? fmt(o.allowed) : '-'}</td></tr>`).join('')}</tbody></table>
        <p class="xs subtle" style="padding:10px 16px">A WAF filters malicious HTTP requests. It cannot fix design, cryptography or authorisation flaws inside the application, so those rows say so rather than claiming coverage.</p></div>
      <div class="card mt-4"><div class="card-body" style="padding-bottom:0">${cardHead('Threat classification', { sub: 'Every attack type seen in the period, with its OWASP and MITRE ATT&CK mapping.' })}</div>
        ${p.threats.length ? `<table class="dt"><thead><tr><th class="first">Type</th><th>OWASP</th><th>MITRE</th><th class="r">Blocked</th><th class="r last">Reached app</th></tr></thead><tbody>${p.threats.map((t) => `<tr><td class="first"><b>${esc(t.label)}</b></td><td class="small">${esc(t.owasp)}</td><td>${t.mitre !== '-' ? `<a class="mono small" href="https://attack.mitre.org/techniques/${esc(t.mitre)}/" target="_blank" rel="noopener">${esc(t.mitre)}</a>` : '-'}</td><td class="r num">${fmt(t.blocked)}</td><td class="r num last">${fmt(t.allowed)}</td></tr>`).join('')}</tbody></table>`
          : `<div class="card-body">${empty({ title: 'No attacks recorded in this period', ic: 'shield' })}</div>`}</div>`;
    offs.push(bindSegmented(host, (n, v) => { win = +v; load(); }));
  }

  load().catch((e) => toast(esc(e.message), 'critical'));
  return () => offs.forEach((f) => f());
}
