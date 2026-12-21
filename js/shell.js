// App shell: sidebar navigation, top bar (engine status, theme), command palette.

import { store } from './core/store.js';
import { esc, on, $ } from './core/util.js';
import { icon, logoMark } from './ui/icons.js';
import { closePopovers, openModal } from './ui/components.js';
import { navigate, parseHash } from './core/router.js';
import { engineStatus, onEngineStatus, api } from './core/api.js';

export const NAV = [
  { items: [{ id: 'overview', label: 'Overview', icon: 'overview', href: '#/overview' }] },
  {
    group: 'Protection', items: [
      { id: 'live', label: 'Live Monitor', icon: 'activity', href: '#/live', primary: true },
      { id: 'traffic', label: 'Traffic Analytics', icon: 'globe', href: '#/traffic' },
      { id: 'incidents', label: 'Incidents', icon: 'siren', href: '#/incidents', badge: () => openIncidents, badgeTip: 'Open incidents' },
      { id: 'posture', label: 'Posture & OWASP', icon: 'target', href: '#/posture' },
    ],
  },
  {
    group: 'Intelligence', items: [
      { id: 'ai', label: 'Waymark AI', icon: 'sparkle', href: '#/ai' },
      { id: 'learning', label: 'Learning & Model', icon: 'layers', href: '#/learning', badge: () => pending, badgeTip: 'Items waiting for your review' },
    ],
  },
  {
    group: 'Configuration', items: [
      { id: 'engine', label: 'Engine & Rules', icon: 'shield', href: '#/engine' },
      { id: 'rulebuilder', label: 'Rule Builder', icon: 'rules', href: '#/rules/new' },
    ],
  },
  {
    group: 'Platform', items: [
      { id: 'health', label: 'System Health', icon: 'health', href: '#/health' },
      { id: 'reports', label: 'Reports', icon: 'report', href: '#/reports' },
      { id: 'settings', label: 'Settings', icon: 'gear', href: '#/settings' },
      { id: 'docs', label: 'Documentation', icon: 'book', href: '#/docs' },
    ],
  },
];

let activeNav = 'overview';
let pending = 0;
let openIncidents = 0;

export function renderShell(root) {
  root.innerHTML = `
  <a class="sr-only" href="#main">Skip to content</a>
  <div class="app ${store.prefs.collapsed ? 'collapsed' : ''}" id="app">
    <aside class="sidebar" aria-label="Primary">
      <div class="brand">${logoMark(28)}<div class="brand-name">Cairnwall<span>WAF</span></div></div>
      <nav class="nav" id="nav"></nav>
      <div class="sidebar-foot">
        <button class="nav-item" style="width:100%;border:0;background:none;cursor:pointer" id="collapse-btn" aria-label="Collapse sidebar">${icon('panel')}<span class="nav-label">Collapse</span></button>
      </div>
    </aside>
    <div class="main">
      <header class="topbar">
        <button class="icon-btn mobile-only" id="mobile-menu" aria-label="Open navigation">${icon('menu')}</button>
        <button class="search-trigger" id="search-trigger" aria-label="Search and commands">${icon('search')}<span class="grow" style="text-align:left">Search events, IPs, pages…</span><span class="kbd hide-sm">Ctrl K</span></button>
        <div class="right row">
          <a class="sim-pill" id="engine-pill" href="#/health" data-tip="Checking for the Cairnwall engine…">${icon('info', 'sm')}<span>CHECKING…</span></a>
          <button class="icon-btn" id="theme-toggle" aria-label="Toggle theme" data-tip="Toggle light / dark">${icon(store.prefs.theme === 'dark' ? 'sun' : 'moon')}</button>
          <button class="icon-btn" id="help-btn" aria-label="Keyboard shortcuts" data-tip="Keyboard shortcuts">${icon('command')}</button>
        </div>
      </header>
      <main class="content" id="main" tabindex="-1"></main>
    </div>
  </div>`;

  renderNav();
  $('#collapse-btn').onclick = () => { store.setPref('collapsed', !store.prefs.collapsed); $('#app').classList.toggle('collapsed', store.prefs.collapsed); renderNav(); };
  $('#mobile-menu').onclick = () => $('#app').classList.toggle('mobile-open');
  $('#theme-toggle').onclick = () => setTheme(store.prefs.theme === 'dark' ? 'light' : 'dark');
  $('#search-trigger').onclick = () => openPalette();
  $('#help-btn').onclick = () => showShortcuts();
  on(document.getElementById('nav'), 'click', 'a', () => $('#app').classList.remove('mobile-open'));

  document.addEventListener('keydown', (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
    else if (!typing && e.key === '/') { e.preventDefault(); openPalette(); }
    else if (!typing && e.key === '?') { e.preventDefault(); showShortcuts(); }
    else if (!typing && e.key === '[') { $('#collapse-btn').click(); }
  });

  const pill = $('#engine-pill');
  onEngineStatus((st) => {
    const live = !!st?.engine?.caddy;
    pill.classList.toggle('live', live);
    pill.querySelector('span').textContent = st ? (live ? 'ENGINE ONLINE' : 'EDGE DOWN') : 'NO ENGINE';
    pill.dataset.tip = st
      ? (live ? 'The Cairnwall edge (Caddy + Coraza + OWASP CRS) is inspecting traffic.' : 'The control plane is running but the Caddy + Coraza edge is not, so no traffic is being inspected.')
      : 'No Cairnwall engine is serving this console (for example a static Netlify copy). Pages show "not connected".';
    if (st) refreshPending();
  });
  engineStatus(true);
  setInterval(() => { if (!document.hidden) engineStatus(true); }, 30000);
}

async function refreshPending() {
  try {
    const [s, m, inc] = await Promise.all([api.get('suggestions'), api.get('model'), api.get('incidents')]);
    pending = s.suggestions.filter((x) => x.status === 'pending').length + m.versions.filter((v) => v.status === 'candidate').length;
    openIncidents = inc.incidents.filter((i) => i.status !== 'resolved').length;
  } catch { pending = 0; openIncidents = 0; }
  renderNav();
}

export function setActiveNav(id) { activeNav = id; renderNav(); }

function renderNav() {
  const nav = document.getElementById('nav');
  if (!nav) return;
  nav.innerHTML = NAV.map((g) => `<div class="nav-group">${g.group ? `<div class="nav-group-label">${esc(g.group)}</div>` : ''}
    ${g.items.map((it) => {
      const b = it.badge?.() || 0;
      return `<a class="nav-item ${it.id === activeNav ? 'active' : ''} ${it.primary ? 'primary-module' : ''}" href="${it.href}" ${it.id === activeNav ? 'aria-current="page"' : ''} ${store.prefs.collapsed ? `data-tip="${esc(it.label)}"` : ''}>${icon(it.icon)}<span class="nav-label">${esc(it.label)}</span>${b ? `<span class="nav-badge" title="${esc(it.badgeTip || '')}">${b}</span>` : ''}</a>`;
    }).join('')}</div>`).join('');
}

export function setTheme(t) {
  store.setPref('theme', t);
  document.documentElement.dataset.theme = t;
  $('#theme-toggle').innerHTML = icon(t === 'dark' ? 'sun' : 'moon');
}

// ---------------------------------------------------------------------------
// Command palette: pages, actions and event search
// ---------------------------------------------------------------------------
function paletteItems(q) {
  const ql = q.toLowerCase().trim();
  const match = (s) => !ql || s.toLowerCase().includes(ql);
  const groups = [];
  const pages = NAV.flatMap((g) => g.items).filter((i) => match(i.label)).map((i) => ({ title: i.label, sub: 'Go to page', icon: i.icon, run: () => (location.hash = i.href) }));
  const actions = [
    { title: 'Create a custom WAF rule', sub: 'Rule Builder', icon: 'plus', run: () => navigate('rules/new') },
    { title: 'Retrain the ML model', sub: 'Learning & Model', icon: 'refresh', run: () => navigate('learning') },
    { title: 'Block or allow an IP address', sub: 'Engine & Rules', icon: 'ban', run: () => navigate('engine', { tab: 'iplists' }) },
    { title: 'Test a request against the model', sub: 'Learning & Model', icon: 'sparkle', run: () => navigate('learning', { tab: 'test' }) },
    { title: 'Generate a report', sub: 'Reports', icon: 'report', run: () => navigate('reports') },
    { title: `Switch to ${store.prefs.theme === 'dark' ? 'light' : 'dark'} theme`, sub: 'Appearance', icon: store.prefs.theme === 'dark' ? 'sun' : 'moon', run: () => setTheme(store.prefs.theme === 'dark' ? 'light' : 'dark') },
  ].filter((a) => match(a.title));
  if (ql.length >= 2) {
    const isIp = /^[0-9a-f:.]+$/i.test(ql) && /[.:]/.test(ql);
    const items = [{ title: isIp ? `All events from ${q.trim()}` : `Search events for “${q.trim()}”`, sub: 'Live Monitor', icon: 'events', run: () => navigate('live', { q: q.trim() }) }];
    if (ql.length > 3) items.push({ title: `Ask Waymark: “${q.trim()}”`, sub: 'Plain-English question', icon: 'sparkle', run: () => navigate('ai', { q: q.trim() }) });
    groups.push(['Search real traffic', items]);
  }
  if (actions.length) groups.push(['Actions', actions.slice(0, 6)]);
  if (pages.length) groups.push(['Pages', pages]);
  return groups;
}

export function openPalette(initial = '') {
  if (document.querySelector('.palette')) return;
  const ov = document.createElement('div'); ov.className = 'overlay';
  const p = document.createElement('div'); p.className = 'palette'; p.setAttribute('role', 'dialog'); p.setAttribute('aria-label', 'Command palette');
  p.innerHTML = `<div class="palette-input">${icon('search')}<input placeholder="Search events, IPs, pages or commands…" aria-label="Search" value="${esc(initial)}" role="combobox" aria-expanded="true" aria-controls="pal-list"><span class="kbd">Esc</span></div><div class="palette-list" id="pal-list" role="listbox"></div>
    <div class="palette-foot"><span><span class="kbd">↑</span> <span class="kbd">↓</span> navigate</span><span><span class="kbd">Enter</span> open</span><span>Type an IP, a path like <span class="mono">/login</span> or a payload fragment to search traffic</span></div>`;
  document.body.append(ov, p);
  const input = p.querySelector('input'); const list = p.querySelector('.palette-list');
  let sel = 0, flat = [];
  const close = () => { ov.remove(); p.remove(); document.removeEventListener('keydown', key, true); };
  const draw = () => {
    const groups = paletteItems(input.value);
    flat = groups.flatMap(([, l]) => l);
    sel = Math.min(sel, Math.max(0, flat.length - 1));
    let k = 0;
    list.innerHTML = groups.length ? groups.map(([g, l]) => `<div class="palette-group">${esc(g)}</div>${l.map((it) => { const i = k++; return `<div class="palette-item ${i === sel ? 'sel' : ''}" data-i="${i}" role="option" aria-selected="${i === sel}">${icon(it.icon)}<span class="pi-title truncate">${esc(it.title)}</span><span class="right xs subtle truncate" style="max-width:40%">${esc(it.sub)}</span></div>`; }).join('')}`).join('') : `<div class="empty"><h4>No results</h4></div>`;
    list.querySelector('.sel')?.scrollIntoView({ block: 'nearest' });
  };
  const run = (i) => { const it = flat[i]; if (it) { close(); it.run(); } };
  const key = (e) => {
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(flat.length - 1, sel + 1); draw(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); draw(); }
    else if (e.key === 'Enter') { e.preventDefault(); run(sel); }
  };
  document.addEventListener('keydown', key, true);
  input.addEventListener('input', () => { sel = 0; draw(); });
  ov.onclick = close;
  on(list, 'click', '[data-i]', (e, el) => run(+el.dataset.i));
  draw();
  input.focus();
}

function showShortcuts() {
  const rows = [['Ctrl / ⌘ + K', 'Command palette & traffic search'], ['/', 'Open search'], ['?', 'Show this help'], ['[', 'Collapse / expand sidebar'], ['Esc', 'Close dialogs and drawers']];
  openModal({ title: 'Keyboard shortcuts', body: `<table class="dt">${rows.map(([k, v]) => `<tr><td class="first"><span class="kbd">${esc(k)}</span></td><td>${esc(v)}</td></tr>`).join('')}</table>`, footer: '<button class="btn" data-close>Close</button>' });
}

export function currentRoute() { return parseHash(); }
export { closePopovers };
