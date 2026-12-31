// Reusable UI building blocks. Template-string components + a few stateful widgets.

import { esc, on, compact, fmt } from '../core/util.js';
import { icon } from './icons.js';
import { SEV_LABEL, MODES } from '../data/catalog.js';
import { store } from '../core/store.js';

// ---------------------------------------------------------------------------
// Atoms
// ---------------------------------------------------------------------------
export const badge = (text, tone = '', ic = '') => `<span class="badge ${tone}">${ic ? icon(ic) : ''}${esc(text)}</span>`;
export const sev = (s) => `<span class="sev ${esc(s)}"><span class="sev-mark"></span>${esc(SEV_LABEL[s] || s)}</span>`;
export const statusDot = (text, tone) => `<span class="status-dot ${tone}">${esc(text)}</span>`;
export const aiTag = (text = 'AI suggestion') => `<span class="ai-tag">${icon('sparkle', 'sm')}${esc(text)}</span>`;
export const confirmedTag = (text = 'Confirmed finding') => `<span class="confirmed-tag">${icon('checkCircle', 'sm')}${esc(text)}</span>`;
export const help = (text) => `<span class="help" tabindex="0" data-tip="${esc(text)}">${icon('help', 'sm')}</span>`;
export const confidence = (v) => `<span class="confidence" data-tip="Model confidence that this assessment is correct. Not a probability of compromise.">${aiConfidenceIcon()}<span class="confidence-bar"><i style="width:${Math.round(v * 100)}%"></i></span><b class="num">${Math.round(v * 100)}%</b></span>`;
const aiConfidenceIcon = () => '';

export const ACTION_TONE = { blocked: 'critical', challenged: 'warning', logged: 'info', allowed: 'good' };
export const actionBadge = (a) => badge(a[0].toUpperCase() + a.slice(1), ACTION_TONE[a] || '', a === 'blocked' ? 'ban' : a === 'challenged' ? 'fingerprint' : a === 'logged' ? 'eye' : 'check');
export const modeBadge = (m) => badge(MODES[m]?.label || m, MODES[m]?.tone || '', m === 'blocking' ? 'ban' : m === 'detection' ? 'eye' : 'activity');
export const TRIAGE = { open: ['Open', ''], triaged: ['Triaged', 'info'], confirmed: ['Confirmed malicious', 'critical'], false_positive: ['False positive', 'good'] };
export const triageBadge = (t) => badge(TRIAGE[t]?.[0] || t, TRIAGE[t]?.[1] || '');

export function kpi({ label, value, delta, deltaGood, meta = '', tip = '', spark = '', id = '' }) {
  const dcls = delta == null ? '' : deltaGood == null ? 'flat' : deltaGood ? 'good' : 'bad';
  return `<div class="card kpi" ${id ? `id="${id}"` : ''}>
    <div class="kpi-label">${esc(label)}${tip ? help(tip) : ''}</div>
    <div class="kpi-value num">${value}</div>
    <div class="kpi-meta">${delta != null ? `<span class="delta ${dcls}">${icon(String(delta).startsWith('-') ? 'down' : 'up', 'sm')}${esc(String(delta).replace(/^[-+]/, ''))}</span>` : ''}${meta}</div>
    ${spark ? `<div class="spark">${spark}</div>` : ''}
  </div>`;
}

export function cardHead(title, { sub = '', right = '', tip = '' } = {}) {
  return `<div class="card-head"><div><div class="card-title row gap-1">${esc(title)}${tip ? help(tip) : ''}</div>${sub ? `<div class="card-sub">${sub}</div>` : ''}</div><div class="right row">${right}</div></div>`;
}

export function pageHead({ title, sub = '', crumbs = [], actions = '' }) {
  return `<div class="page-head">
    <div>
      ${crumbs.length ? `<div class="crumbs">${crumbs.map((c, i) => (c.href ? `<a href="${c.href}">${esc(c.label)}</a>` : `<span>${esc(c.label)}</span>`) + (i < crumbs.length - 1 ? icon('chevR', 'sm') : '')).join('')}</div>` : ''}
      <h1 class="page-title">${esc(title)}</h1>
      ${sub ? `<p class="page-sub">${sub}</p>` : ''}
    </div>
    <div class="row wrap">${actions}</div>
  </div>`;
}

export function empty({ title = 'Nothing here yet', body = '', ic = 'search', action = '' } = {}) {
  return `<div class="empty"><div class="empty-icon">${icon(ic, 'lg')}</div><h4>${esc(title)}</h4>${body ? `<p class="small">${body}</p>` : ''}${action}</div>`;
}
export function errorState({ title = 'Something went wrong', body = '', retry = '' } = {}) {
  return `<div class="empty error-state"><div class="empty-icon">${icon('alert', 'lg')}</div><h4>${esc(title)}</h4><p class="small">${body}</p>${retry}</div>`;
}
export function skeleton(rows = 4, h = 14) {
  return `<div class="col gap-3">${Array.from({ length: rows }, (_, i) => `<div class="skeleton" style="height:${h}px;width:${90 - (i % 3) * 18}%"></div>`).join('')}</div>`;
}

export function tabs(list, active, { attr = 'data-tab' } = {}) {
  return `<div class="tabs" role="tablist">${list.map((t) => `<button class="tab ${t.id === active ? 'on' : ''}" role="tab" aria-selected="${t.id === active}" ${attr}="${t.id}">${t.icon ? icon(t.icon, 'sm') : ''}${esc(t.label)}${t.count != null ? `<span class="count">${t.count}</span>` : ''}</button>`).join('')}</div>`;
}

export function toggle(name, checked, { disabled = false, label = '' } = {}) {
  return `<label class="toggle" ${label ? `aria-label="${esc(label)}"` : ''}><input type="checkbox" name="${esc(name)}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''}><span></span></label>`;
}

export function segmented(name, options, value) {
  return `<div class="btn-group" role="group" data-seg="${esc(name)}">${options.map((o) => `<button type="button" data-val="${esc(o.value)}" class="${o.value === value ? 'on' : ''}">${esc(o.label)}</button>`).join('')}</div>`;
}

export function permBtn(perm, html) {
  // Render a button disabled with explanation when the active role lacks permission.
  if (store.can(perm)) return html;
  return html.replace('<button', `<button disabled data-tip="Your role (${esc(store.prefs.role)}) cannot perform this action."`);
}

export function hbarList(items, { color = 'var(--s1)', fmtVal = compact, max } = {}) {
  const m = max ?? Math.max(1, ...items.map((i) => i.value));
  return `<div class="hbar-list">${items.map((i) => `<div class="hbar" data-tip="${esc(i.label)}: ${fmt(i.value)}">
    <span class="truncate">${i.href ? `<a href="${i.href}">${esc(i.label)}</a>` : esc(i.label)}${i.sub ? ` <span class="subtle">${esc(i.sub)}</span>` : ''}</span><b class="num">${fmtVal(i.value)}</b>
    <div class="track"><i style="width:${(i.value / m) * 100}%;background:${i.color || color}"></i></div></div>`).join('')}</div>`;
}

export function progress(value, tone = '') {
  return `<div class="progress ${tone}"><i style="width:${Math.max(0, Math.min(100, value))}%"></i></div>`;
}

// ---------------------------------------------------------------------------
// Tooltip (global, delegated on [data-tip] / [data-tip-html])
// ---------------------------------------------------------------------------
let tipEl;
export function initTooltips() {
  tipEl = document.createElement('div');
  tipEl.className = 'tooltip';
  tipEl.setAttribute('role', 'tooltip');
  document.body.appendChild(tipEl);
  let current = null;
  const show = (el, x, y) => {
    const html = el.getAttribute('data-tip-html');
    const text = el.getAttribute('data-tip');
    if (!html && !text) return;
    if (html) tipEl.innerHTML = html; else tipEl.textContent = text;
    tipEl.classList.add('show');
    position(x, y, el);
  };
  const position = (x, y, el) => {
    const r = tipEl.getBoundingClientRect();
    let left, top;
    if (x == null) { const b = el.getBoundingClientRect(); left = b.left + b.width / 2 - r.width / 2; top = b.top - r.height - 8; if (top < 4) top = b.bottom + 8; }
    else { left = x + 14; top = y + 14; if (left + r.width > innerWidth - 8) left = x - r.width - 14; if (top + r.height > innerHeight - 8) top = y - r.height - 14; }
    tipEl.style.left = `${Math.max(6, Math.min(innerWidth - r.width - 6, left))}px`;
    tipEl.style.top = `${Math.max(6, top)}px`;
  };
  document.addEventListener('mouseover', (e) => {
    const el = e.target.closest('[data-tip],[data-tip-html]');
    if (el !== current) { current = el; if (!el) tipEl.classList.remove('show'); else show(el, e.clientX, e.clientY); }
  });
  document.addEventListener('mousemove', (e) => { if (current && current.hasAttribute('data-tip-follow') === false && current.closest('svg')) position(e.clientX, e.clientY, current); });
  document.addEventListener('focusin', (e) => { const el = e.target.closest('[data-tip]'); if (el) { current = el; show(el); } });
  document.addEventListener('focusout', () => { current = null; tipEl.classList.remove('show'); });
  document.addEventListener('scroll', () => { current = null; tipEl.classList.remove('show'); }, true);
}
/** Programmatic tooltip for charts. */
export const chartTip = {
  show(html, x, y) { if (!tipEl) return; tipEl.innerHTML = html; tipEl.classList.add('show'); const r = tipEl.getBoundingClientRect(); let l = x + 14, t = y + 14; if (l + r.width > innerWidth - 8) l = x - r.width - 14; if (t + r.height > innerHeight - 8) t = y - r.height - 14; tipEl.style.left = `${l}px`; tipEl.style.top = `${t}px`; },
  hide() { tipEl?.classList.remove('show'); },
};

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------
export function toast(message, tone = 'good', { title = '', action } = {}) {
  let host = document.querySelector('.toasts');
  if (!host) { host = document.createElement('div'); host.className = 'toasts'; host.setAttribute('aria-live', 'polite'); document.body.appendChild(host); }
  const el = document.createElement('div');
  el.className = `toast ${tone}`;
  const ic = { good: 'checkCircle', critical: 'xCircle', warning: 'alert', ai: 'sparkle', info: 'info' }[tone] || 'info';
  el.innerHTML = `<span class="t-icon">${icon(ic)}</span><div class="grow">${title ? `<b>${esc(title)}</b><br>` : ''}<span class="${title ? 'muted' : ''}">${message}</span>${action ? `<div class="mt-2"><button class="btn xs" data-t-act>${esc(action.label)}</button></div>` : ''}</div><button class="icon-btn" style="width:22px;height:22px" aria-label="Dismiss">${icon('x', 'sm')}</button>`;
  host.appendChild(el);
  const close = () => { el.classList.add('out'); setTimeout(() => el.remove(), 220); };
  el.querySelector('[aria-label="Dismiss"]').onclick = close;
  if (action) el.querySelector('[data-t-act]').onclick = () => { action.onClick(); close(); };
  setTimeout(close, 5200);
}

// ---------------------------------------------------------------------------
// Modal / drawer / confirm
// ---------------------------------------------------------------------------
const stack = [];
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && stack.length) { e.preventDefault(); stack[stack.length - 1](); } });

function trapFocus(container) {
  const f = () => [...container.querySelectorAll('button:not([disabled]),input:not([disabled]),select,textarea,a[href],[tabindex]:not([tabindex="-1"])')];
  container.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab') return;
    const items = f(); if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
  setTimeout(() => (container.querySelector('[autofocus]') || f()[0])?.focus(), 30);
}

export function openModal({ title, body, footer = '', size = '', onMount, onClose }) {
  const prev = document.activeElement;
  const ov = document.createElement('div'); ov.className = 'overlay';
  const m = document.createElement('div'); m.className = `modal ${size}`; m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true'); m.setAttribute('aria-label', title);
  m.innerHTML = `<div class="modal-head"><div class="modal-title grow">${esc(title)}</div><button class="icon-btn" data-close aria-label="Close">${icon('x')}</button></div><div class="modal-body">${body}</div>${footer ? `<div class="modal-foot">${footer}</div>` : ''}`;
  document.body.append(ov, m);
  const close = () => { const i = stack.indexOf(close); if (i >= 0) stack.splice(i, 1); ov.remove(); m.remove(); onClose?.(); prev?.focus?.(); };
  stack.push(close);
  ov.onclick = close;
  on(m, 'click', '[data-close]', close);
  trapFocus(m);
  onMount?.(m, close);
  return { el: m, close };
}

export function openDrawer({ title, sub = '', body, footer = '', onMount, width }) {
  const prev = document.activeElement;
  const ov = document.createElement('div'); ov.className = 'overlay';
  const d = document.createElement('aside'); d.className = 'drawer'; d.setAttribute('role', 'dialog'); d.setAttribute('aria-modal', 'true'); d.setAttribute('aria-label', title);
  if (width) d.style.width = `min(${width}px, 100vw)`;
  d.innerHTML = `<div class="drawer-head"><div class="grow"><div class="modal-title">${title}</div>${sub ? `<div class="small muted mt-2">${sub}</div>` : ''}</div><button class="icon-btn" data-close aria-label="Close">${icon('x')}</button></div><div class="drawer-body">${body}</div>${footer ? `<div class="drawer-foot">${footer}</div>` : ''}`;
  document.body.append(ov, d);
  const close = () => { const i = stack.indexOf(close); if (i >= 0) stack.splice(i, 1); ov.remove(); d.remove(); prev?.focus?.(); };
  stack.push(close);
  ov.onclick = close;
  on(d, 'click', '[data-close]', close);
  trapFocus(d);
  onMount?.(d, close);
  return { el: d, close };
}

export function confirmDialog({ title, body, confirmLabel = 'Confirm', tone = 'primary', requireText = '', withComment = false }) {
  return new Promise((resolve) => {
    let done = false;
    const { el, close } = openModal({
      title,
      body: `<div class="col gap-3"><div class="muted">${body}</div>
        ${withComment ? `<div class="field"><label for="cd-comment">Comment (recorded in audit log)</label><textarea id="cd-comment" class="textarea" placeholder="Optional justification"></textarea></div>` : ''}
        ${requireText ? `<div class="field"><label for="cd-text">Type <b class="mono">${esc(requireText)}</b> to confirm</label><input id="cd-text" class="input" autocomplete="off"></div>` : ''}</div>`,
      footer: `<button class="btn" data-close>Cancel</button><button class="btn ${tone}" data-ok ${requireText ? 'disabled' : ''}>${esc(confirmLabel)}</button>`,
      onClose: () => { if (!done) resolve(null); },
      onMount: (m) => {
        const ok = m.querySelector('[data-ok]');
        const txt = m.querySelector('#cd-text');
        txt?.addEventListener('input', () => { ok.disabled = txt.value.trim() !== requireText; });
        ok.onclick = () => { done = true; const comment = m.querySelector('#cd-comment')?.value || ''; close(); resolve({ comment }); };
      },
    });
    return el;
  });
}

// ---------------------------------------------------------------------------
// Popover menu
// ---------------------------------------------------------------------------
export function popover(anchor, html, { align = 'right', onMount, className = '' } = {}) {
  closePopovers();
  const p = document.createElement('div');
  p.className = `popover ${className}`;
  p.innerHTML = html;
  document.body.appendChild(p);
  const b = anchor.getBoundingClientRect();
  const r = p.getBoundingClientRect();
  let left = align === 'right' ? b.right - r.width : b.left;
  left = Math.max(8, Math.min(innerWidth - r.width - 8, left));
  let top = b.bottom + 6;
  if (top + r.height > innerHeight - 8) top = Math.max(8, b.top - r.height - 6);
  p.style.left = `${left}px`; p.style.top = `${top}px`;
  const off = (e) => { if (!p.contains(e.target) && !anchor.contains(e.target)) closePopovers(); };
  setTimeout(() => document.addEventListener('mousedown', off), 0);
  p._off = off;
  onMount?.(p, closePopovers);
  return p;
}
export function closePopovers() {
  document.querySelectorAll('.popover').forEach((p) => { document.removeEventListener('mousedown', p._off); p.remove(); });
}

// ---------------------------------------------------------------------------
// DataTable — sortable, searchable, filterable, paginated, expandable rows.
// ---------------------------------------------------------------------------
export class DataTable {
  /**
   * @param {HTMLElement} el
   * @param {{columns: Array, rows: Array|Function, pageSize?: number, search?: Function, expand?: Function,
   *   onRowClick?: Function, empty?: object, toolbar?: string, rowId?: Function, initialSort?: {key, dir},
   *   selectable?: boolean, onSelect?: Function, rowClass?: Function}} opts
   */
  constructor(el, opts) {
    this.el = el; this.o = { pageSize: 12, rowId: (r) => r.id, ...opts };
    this.sort = opts.initialSort || null;
    this.page = 0; this.query = ''; this.expanded = new Set(); this.selected = new Set();
    this.render();
    on(el, 'click', 'th.sortable', (e, th) => {
      const k = th.dataset.key;
      this.sort = this.sort?.key === k ? { key: k, dir: this.sort.dir === 'asc' ? 'desc' : 'asc' } : { key: k, dir: 'desc' };
      this.renderBody();
    });
    on(el, 'click', '[data-exp]', (e, b) => { e.stopPropagation(); const id = b.dataset.exp; this.expanded.has(id) ? this.expanded.delete(id) : this.expanded.add(id); this.renderBody(); });
    on(el, 'click', '[data-page]', (e, b) => { this.page = +b.dataset.page; this.renderBody(); });
    on(el, 'input', '[data-dt-search]', (e, i) => { this.query = i.value.trim().toLowerCase(); this.page = 0; this.renderBody(); });
    on(el, 'change', '[data-sel]', (e, c) => { c.checked ? this.selected.add(c.dataset.sel) : this.selected.delete(c.dataset.sel); this.o.onSelect?.([...this.selected]); this.renderBody(); });
    on(el, 'change', '[data-sel-all]', (e, c) => { const ids = this.pageRows.map(this.o.rowId); ids.forEach((id) => (c.checked ? this.selected.add(id) : this.selected.delete(id))); this.o.onSelect?.([...this.selected]); this.renderBody(); });
    on(el, 'click', 'tr.data-row', (e, tr) => {
      if (e.target.closest('button,a,input,select,label,[data-no-row]')) return;
      const row = this.lastRows.find((r) => String(this.o.rowId(r)) === tr.dataset.id);
      if (!row) return;
      if (this.o.onRowClick) this.o.onRowClick(row, e);
      else if (this.o.expand) { const id = tr.dataset.id; this.expanded.has(id) ? this.expanded.delete(id) : this.expanded.add(id); this.renderBody(); }
    });
  }
  get rows() { return typeof this.o.rows === 'function' ? this.o.rows() : this.o.rows; }
  setRows(rows) { this.o.rows = rows; this.page = 0; this.renderBody(); }
  refresh() { this.renderBody(); }
  clearSelection() { this.selected.clear(); this.renderBody(); }
  render() {
    const { toolbar, searchPlaceholder } = this.o;
    this.el.innerHTML = `${toolbar !== false ? `<div class="table-toolbar">${this.o.search ? `<div class="input-icon" style="width:260px">${icon('search')}<input class="input" data-dt-search placeholder="${esc(searchPlaceholder || 'Search…')}" aria-label="Search table"></div>` : ''}${toolbar || ''}</div>` : ''}<div class="table-wrap" data-body></div><div data-foot></div>`;
    this.renderBody();
  }
  filtered() {
    let rows = this.rows.slice();
    if (this.query && this.o.search) rows = rows.filter((r) => this.o.search(r).toLowerCase().includes(this.query));
    if (this.sort) {
      const col = this.o.columns.find((c) => c.key === this.sort.key);
      const val = col?.sortValue || ((r) => r[this.sort.key]);
      const dir = this.sort.dir === 'asc' ? 1 : -1;
      rows.sort((a, b) => { const x = val(a), y = val(b); return (x > y ? 1 : x < y ? -1 : 0) * dir; });
    }
    return rows;
  }
  renderBody() {
    const { columns, pageSize, expand, selectable } = this.o;
    const rows = this.filtered();
    this.lastRows = rows;
    const pages = Math.max(1, Math.ceil(rows.length / pageSize));
    if (this.page >= pages) this.page = pages - 1;
    const pageRows = rows.slice(this.page * pageSize, this.page * pageSize + pageSize);
    this.pageRows = pageRows;
    const body = this.el.querySelector('[data-body]');
    const colCount = columns.length + (expand ? 1 : 0) + (selectable ? 1 : 0);
    if (!rows.length) {
      body.innerHTML = empty(this.o.empty || { title: this.query ? 'No matching results' : 'No records', body: this.query ? 'Try a different search term or clear filters.' : '' });
      this.el.querySelector('[data-foot]').innerHTML = '';
      return;
    }
    const allSel = pageRows.length && pageRows.every((r) => this.selected.has(String(this.o.rowId(r))));
    body.innerHTML = `<table class="dt"><thead><tr>
      ${selectable ? `<th class="first" style="width:32px"><input type="checkbox" class="checkbox" data-sel-all ${allSel ? 'checked' : ''} aria-label="Select page"></th>` : ''}
      ${expand ? `<th class="${selectable ? '' : 'first'}" style="width:34px"></th>` : ''}
      ${columns.map((c, i) => `<th class="${c.sortable !== false ? 'sortable' : ''} ${this.sort?.key === c.key ? 'sorted' : ''} ${c.align === 'right' ? 'r' : ''} ${!expand && !selectable && i === 0 ? 'first' : ''} ${i === columns.length - 1 ? 'last' : ''}" data-key="${c.key}" style="${c.width ? `width:${c.width}` : ''}" ${c.sortable !== false ? `aria-sort="${this.sort?.key === c.key ? (this.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}"` : ''}>${esc(c.label)}${c.sortable !== false ? `<span class="sort-ind">${this.sort?.key === c.key ? (this.sort.dir === 'asc' ? '↑' : '↓') : '↕'}</span>` : ''}</th>`).join('')}
    </tr></thead><tbody>
    ${pageRows.map((r) => {
      const id = String(this.o.rowId(r));
      const isExp = this.expanded.has(id);
      return `<tr class="data-row ${this.o.onRowClick || expand ? 'clickable' : ''} ${isExp ? 'expanded' : ''} ${this.o.rowClass?.(r) || ''}" data-id="${esc(id)}">
        ${selectable ? `<td class="first"><input type="checkbox" class="checkbox" data-sel="${esc(id)}" ${this.selected.has(id) ? 'checked' : ''} aria-label="Select row"></td>` : ''}
        ${expand ? `<td class="${selectable ? '' : 'first'}"><button class="expander" data-exp="${esc(id)}" aria-expanded="${isExp}" aria-label="Expand row">${icon('chevR', 'sm')}</button></td>` : ''}
        ${columns.map((c, i) => `<td class="${c.align === 'right' ? 'r' : ''} ${!expand && !selectable && i === 0 ? 'first' : ''} ${i === columns.length - 1 ? 'last' : ''} ${c.cls || ''}">${c.render ? c.render(r) : esc(r[c.key])}</td>`).join('')}
      </tr>${isExp ? `<tr class="detail-row"><td colspan="${colCount}">${expand(r)}</td></tr>` : ''}`;
    }).join('')}
    </tbody></table>`;
    const from = this.page * pageSize + 1, to = Math.min(rows.length, from + pageSize - 1);
    this.el.querySelector('[data-foot]').innerHTML = `<div class="table-foot"><span>${this.selected.size ? `<b>${this.selected.size} selected</b> · ` : ''}Showing ${fmt(from)}–${fmt(to)} of ${fmt(rows.length)}</span>
      <div class="pager"><button class="btn sm" data-page="${Math.max(0, this.page - 1)}" ${this.page === 0 ? 'disabled' : ''} aria-label="Previous page">${icon('chevL', 'sm')}</button>
      <span class="small muted">Page ${this.page + 1} of ${pages}</span>
      <button class="btn sm" data-page="${Math.min(pages - 1, this.page + 1)}" ${this.page >= pages - 1 ? 'disabled' : ''} aria-label="Next page">${icon('chevR', 'sm')}</button></div></div>`;
    this.o.afterRender?.(body);
  }
}

// Bind tab bars inside a root. Returns cleanup.
export function bindTabs(root, onChange) {
  return on(root, 'click', '[data-tab]', (e, b) => onChange(b.dataset.tab));
}

// Bind segmented controls; handler(name, value)
export function bindSegmented(root, handler) {
  return on(root, 'click', '[data-seg] button', (e, b) => {
    const grp = b.closest('[data-seg]');
    grp.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
    handler(grp.dataset.seg, b.dataset.val);
  });
}
