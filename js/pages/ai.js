// Waymark AI: plain-English questions and briefings answered locally from the real event store (no LLM).

import { api, engineStatus, notConnected, CAT_LABEL } from '../core/api.js';
import { esc, timeAgo, on } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, tabs, bindTabs, badge, empty, skeleton, toast, segmented, bindSegmented } from '../ui/components.js';
import { setQuery } from '../core/router.js';

const KEY = 'cairnwall.waymark.chat';
const SUGGEST = ['What happened in the last 24 hours?', 'Show SQL injection attempts that were not blocked', 'Who are the top attackers this week?',
  'Which paths are attacked most?', 'Are there likely false positives?', 'How is the ML model doing?', 'What changed in the configuration today?', 'How secure are we right now?'];

export function render(root, { query }) {
  let tab = ['ask', 'briefing'].includes(query.tab) ? query.tab : 'ask';
  let chat = [];
  try { chat = JSON.parse(sessionStorage.getItem(KEY) || '[]'); } catch { chat = []; }
  const offs = [];
  root.innerHTML = `${pageHead({ title: 'Waymark AI', sub: 'Ask about your real traffic in plain English, or read a generated briefing. Answers are computed locally from recorded events: no external AI service, and every answer shows how it was interpreted.' })}<div id="wm">${skeleton(5)}</div>`;
  const host = root.querySelector('#wm');

  engineStatus(true).then((st) => {
    if (!st) { host.innerHTML = notConnected('Waymark AI'); return; }
    host.innerHTML = `${tabs([{ id: 'ask', label: 'Ask Waymark', icon: 'sparkle' }, { id: 'briefing', label: 'Briefing' }], tab)}<div id="pane" class="mt-4"></div>`;
    offs.push(bindTabs(host, (t) => { tab = t; setQuery({ tab }); host.querySelectorAll('[data-tab]').forEach((b) => b.classList.toggle('on', b.dataset.tab === t)); show(); }));
    show();
    if (query.q && tab === 'ask') ask(query.q);
  });

  function show() { const p = host.querySelector('#pane'); offs.splice(1).forEach((f) => f()); (tab === 'ask' ? askView : briefView)(p); }

  function answerHtml(m) {
    const r = m.res;
    return `<div class="row" style="gap:8px;align-items:flex-start"><span class="avatar" style="background:var(--ai-soft);color:var(--ai-ink)">${icon('sparkle', 'sm')}</span><div class="grow ai-block">
      <div class="row wrap" style="gap:6px"><span class="ai-tag">${icon('sparkle', 'sm')}Waymark · computed from recorded events</span>${(r.interpreted || []).map((c) => badge(c, 'outline')).join('')}</div>
      <div class="small mt-2" style="line-height:1.7;white-space:pre-wrap">${esc(r.answer || '')}</div>
      ${r.confidence ? `<div class="xs subtle mt-2">${esc(r.confidence)}</div>` : ''}
      ${r.table && r.table.rows.length ? `<table class="dt mt-3"><thead><tr>${r.table.head.map((h, i) => `<th class="${i === 0 ? 'first' : ''}">${esc(h)}</th>`).join('')}</tr></thead><tbody>${r.table.rows.map((row) => `<tr>${row.map((c, i) => `<td class="${i === 0 ? 'first mono small' : 'small'}">${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>` : ''}
      ${r.rows && r.rows.length ? `<table class="dt mt-3"><tbody>${r.rows.slice(0, 12).map((e) => `<tr class="clickable" data-ev="${esc(e.id)}"><td class="first small nowrap">${timeAgo(e.ts * 1000)}</td><td>${e.verdict === 'blocked' ? badge('Blocked', 'critical') : badge('Allowed', e.category ? 'warning' : 'good')}</td><td class="small">${esc(e.category_label || CAT_LABEL[e.category] || '-')}</td><td class="mono xs truncate" style="max-width:300px">${esc(e.method)} ${esc(e.uri)}</td><td class="last mono small">${esc(e.ip)}</td></tr>`).join('')}</tbody></table>${r.rows.length > 12 ? `<div class="xs subtle mt-2">Showing 12 of ${r.rows.length}.</div>` : ''}` : ''}
      ${r.link ? `<a class="btn xs mt-3" href="${esc(r.link)}">${icon('chevR', 'sm')}Open the full view</a>` : ''}</div></div>`;
  }

  function drawChat(p) {
    const log = p.querySelector('#chat');
    log.innerHTML = chat.length ? chat.map((m) => m.role === 'user'
      ? `<div class="row" style="justify-content:flex-end"><div class="card pad small" style="max-width:70%;background:var(--accent-soft)">${esc(m.text)}</div></div>`
      : m.pending ? `<div class="row small muted" style="gap:8px"><span class="spinner"></span>Searching recorded events…</div>` : answerHtml(m)).join('')
      : empty({ title: 'Ask about your traffic', body: 'For example: "Show SQL injection attempts that were not blocked", or "Who are the top attackers this week?"', ic: 'sparkle' });
    log.scrollTop = log.scrollHeight;
  }

  function askView(p) {
    offs.splice(1).forEach((f) => f());
    p.innerHTML = `<div class="card pad">
      <div id="chat" class="col gap-3" style="max-height:62vh;overflow:auto;padding:4px"></div>
      <form id="ask-form" class="row mt-4"><input id="ask-input" class="input grow" placeholder="Ask about attacks, sources, paths, the model, changes or posture…" aria-label="Ask Waymark" autocomplete="off" maxlength="500"><button class="btn ai" type="submit">${icon('send', 'sm')}Ask</button>${chat.length ? '<button class="btn ghost" type="button" id="clear">Clear</button>' : ''}</form>
      <div class="row wrap mt-3" style="gap:6px">${SUGGEST.map((s) => `<button class="chip" data-sug="${esc(s)}">${esc(s)}</button>`).join('')}</div>
      <p class="xs subtle mt-3">How it works: a local parser turns your question into filters (time window, decision, attack type, IP, path, rule) and an intent. Cairnwall then runs that against the recorded events and writes the answer from the results. It does not guess beyond the data.</p></div>`;
    drawChat(p);
    offs.push(on(p, 'submit', '#ask-form', (e) => { e.preventDefault(); const i = p.querySelector('#ask-input'); const v = i.value.trim(); if (v) { i.value = ''; ask(v); } }));
    offs.push(on(p, 'click', '[data-sug]', (e, b) => ask(b.dataset.sug)));
    offs.push(on(p, 'click', '#clear', () => { chat = []; sessionStorage.removeItem(KEY); askView(p); }));
    offs.push(on(p, 'click', '[data-ev]', async (e, tr) => { const m = await import('./live.js'); m.openLiveEvent(tr.dataset.ev); }));
  }

  async function ask(q) {
    if (tab !== 'ask') { tab = 'ask'; show(); }
    chat.push({ role: 'user', text: q }, { role: 'ai', pending: true });
    const p = host.querySelector('#pane');
    drawChat(p);
    try {
      const res = await api.post('assistant/ask', { q });
      chat[chat.length - 1] = { role: 'ai', res };
    } catch (e) { chat[chat.length - 1] = { role: 'ai', res: { answer: `Request failed: ${e.message}`, interpreted: [] } }; }
    chat = chat.slice(-30);
    try { sessionStorage.setItem(KEY, JSON.stringify(chat)); } catch { /* quota */ }
    if (!p.querySelector('#clear')) askView(p); else drawChat(p);
  }

  function briefView(p) {
    offs.splice(1).forEach((f) => f());
    let win = 86400;
    p.innerHTML = `<div class="card pad"><div class="row between wrap">${segmented('bw', [{ value: '3600', label: 'Last hour' }, { value: '86400', label: 'Last 24 hours' }, { value: '604800', label: 'Last 7 days' }], String(win))}
      <button class="btn sm" id="regen">${icon('refresh', 'sm')}Regenerate</button></div><div id="brief" class="mt-4"></div></div>`;
    const load = async () => {
      const el = p.querySelector('#brief');
      el.innerHTML = skeleton(5);
      try {
        const r = await api.get(`assistant/briefing?window=${win}`);
        el.innerHTML = `<div class="ai-block"><span class="ai-tag">${icon('sparkle', 'sm')}Briefing generated ${new Date().toLocaleTimeString()} from recorded data</span>${r.answer.split('\n\n').map((para) => `<p class="mt-3" style="line-height:1.7">${esc(para)}</p>`).join('')}</div>
          <div class="row wrap mt-3" style="gap:8px"><a class="btn sm" href="#/live">Live Monitor</a><a class="btn sm" href="#/incidents">Incidents</a><a class="btn sm" href="#/learning?tab=suggestions">Suggestions</a></div>`;
      } catch (e) { el.innerHTML = empty({ title: 'Could not build the briefing', body: esc(e.message), ic: 'alert' }); }
    };
    offs.push(bindSegmented(p, (n, v) => { win = +v; load(); }));
    p.querySelector('#regen').onclick = load;
    load();
  }

  return () => offs.forEach((f) => f());
}
