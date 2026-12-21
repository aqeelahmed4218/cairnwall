// Settings: console preferences (stored in this browser) and connection details.

import { store } from '../core/store.js';
import { engineStatus } from '../core/api.js';
import { esc, timeAgo } from '../core/util.js';
import { icon } from '../ui/icons.js';
import { pageHead, cardHead, segmented, bindSegmented, toast } from '../ui/components.js';
import { setTheme } from '../shell.js';

export function render(root) {
  const offs = [];
  const choice = localStorage.getItem('cairnwall.themeChoice') || store.prefs.theme;
  root.innerHTML = `${pageHead({ title: 'Settings', sub: 'Preferences for this console. Protection settings live under Engine & Rules.' })}
    <div class="grid g-2">
      <div class="card pad">${cardHead('Appearance', { sub: 'Saved in this browser only.' })}
        <div class="field"><label>Theme</label>${segmented('theme', [{ value: 'light', label: 'Light' }, { value: 'dark', label: 'Dark' }, { value: 'system', label: 'System' }], choice)}</div>
        <div class="field mt-4"><label>Density</label>${segmented('density', [{ value: 'comfortable', label: 'Comfortable' }, { value: 'compact', label: 'Compact' }], store.prefs.density)}</div>
        <div class="field mt-4"><label>Sidebar</label>${segmented('sidebar', [{ value: 'open', label: 'Expanded' }, { value: 'collapsed', label: 'Collapsed' }], store.prefs.collapsed ? 'collapsed' : 'open')}</div>
      </div>
      <div class="card pad">${cardHead('Engine connection')}<div id="conn" class="small muted">Checking…</div>
        <div class="row wrap mt-4"><a class="btn" href="#/engine">${icon('shield', 'sm')}Protection settings</a><a class="btn" href="#/health">${icon('health', 'sm')}System health</a></div></div>
    </div>`;
  offs.push(bindSegmented(root, (name, v) => {
    if (name === 'theme') {
      localStorage.setItem('cairnwall.themeChoice', v);
      setTheme(v === 'system' ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : v);
    } else if (name === 'density') {
      store.setPref('density', v);
      document.documentElement.dataset.density = v;
    } else if (name === 'sidebar') {
      store.setPref('collapsed', v === 'collapsed');
      document.getElementById('app')?.classList.toggle('collapsed', v === 'collapsed');
    }
    toast('Preference saved.', 'good');
  }));
  engineStatus(true).then((st) => {
    const el = root.querySelector('#conn');
    if (!el) return;
    const base = new URL('api/', location.href.split('#')[0]).href;
    el.innerHTML = st
      ? `<dl class="kv" style="grid-template-columns:140px 1fr"><dt>API</dt><dd class="mono">${esc(base)}</dd><dt>Edge</dt><dd>${st.engine.caddy ? 'Running' : '<b style="color:var(--critical-ink)">Not running</b>'}</dd>
         <dt>Rule set</dt><dd>${esc(st.engine.crs || 'reported after first request')}</dd><dt>Model</dt><dd class="mono">${esc(st.model.version || '-')}</dd>
         <dt>Events stored</dt><dd>${st.events}</dd><dt>Last WAF record</dt><dd>${st.engine.last_audit ? timeAgo(st.engine.last_audit * 1000) : 'none yet'}</dd></dl>
         <p class="xs subtle mt-3">Sign-in is HTTP basic auth at the edge. To sign out, close the browser. The password is the <span class="mono">CAIRNWALL_ADMIN_PASSWORD</span> setting of the deployment.</p>`
      : `No Cairnwall engine is serving this console (expected <span class="mono">${esc(base)}status</span>). This copy cannot show or change protection. Open the console from your engine deployment at <span class="mono">/cairnwall/</span>.`;
  });
  return () => offs.forEach((f) => f());
}
