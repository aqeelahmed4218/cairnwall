// System Health: real status of every component (edge, Coraza, CRS, audit pipeline, model, upstream, storage).

import { api, engineStatus, notConnected } from '../core/api.js';
import { esc, fmt } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, badge, empty, skeleton, toast, confirmDialog } from '../ui/components.js';

const TONE = { good: ['Healthy', 'good', 'checkCircle'], warning: ['Attention', 'warning', 'alert'], critical: ['Down', 'critical', 'xCircle'] };

export function render(root) {
  root.innerHTML = `${pageHead({ title: 'System Health', sub: 'Live checks of every component that protects your site. Refreshes every 10 seconds.', actions: `<button class="btn" id="reload">${icon('refresh', 'sm')}Reload WAF configuration</button>` })}<div id="hp">${skeleton(6)}</div>`;
  const host = root.querySelector('#hp');
  let timer = null;

  async function load() {
    const st = await engineStatus(true);
    if (!st) { host.innerHTML = notConnected('System Health'); root.querySelector('#reload').disabled = true; return; }
    let h;
    try { h = await api.get('health'); } catch (e) { host.innerHTML = `<div class="card">${empty({ title: 'Health check failed', body: esc(e.message), ic: 'alert' })}</div>`; return; }
    const [lbl, tone, ic] = TONE[h.status];
    host.innerHTML = `
      <div class="banner ${tone}" style="margin-bottom:16px">${icon(ic)}<div class="small"><b>${h.status === 'good' ? 'All components healthy.' : h.status === 'warning' ? 'Running, with warnings.' : 'Protection is impaired.'}</b> ${fmt(h.rate_per_min)} requests in the last minute. Checked ${new Date(h.time * 1000).toLocaleTimeString()}.</div></div>
      <div class="grid g-2">${h.components.map((c) => {
        const [l, t, i] = TONE[c.status];
        return `<div class="card pad"><div class="row between"><b>${esc(c.name)}</b>${badge(l, t, i)}</div>
          <p class="small muted mt-2" style="line-height:1.6">${esc(c.detail)}</p>
          ${Object.keys(c.metrics).length ? `<dl class="kv mt-3" style="grid-template-columns:150px 1fr">${Object.entries(c.metrics).map(([k, v]) => `<dt class="small">${esc(k)}</dt><dd class="small mono">${v == null ? '-' : esc(typeof v === 'number' ? fmt(v) : v)}</dd>`).join('')}</dl>` : ''}</div>`;
      }).join('')}</div>`;
    void lbl;
  }

  root.querySelector('#reload').onclick = async () => {
    const ok = await confirmDialog({ title: 'Reload the WAF configuration?', confirmLabel: 'Reload', body: 'Regenerates the Coraza configuration from current settings and rules, and hot-reloads the edge with no downtime. Use this after a restart or if the edge looks out of date.' });
    if (!ok) return;
    try { const r = await api.post('engine/reload'); toast(esc(r.message), r.applied ? 'good' : 'warning'); load(); } catch (e) { toast(esc(e.message), 'critical'); }
  };
  load();
  timer = setInterval(() => { if (!document.hidden) load(); }, 10000);
  return () => clearInterval(timer);
}
