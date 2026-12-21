// Console preferences (theme, density, sidebar). All security data comes from the engine API (core/api.js).

const PREFS_KEY = 'cairnwall.prefs.v1';

function loadPrefs() {
  const sys = matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  const def = { theme: sys, density: 'comfortable', collapsed: false, refresh: 3 };
  try { return { ...def, ...JSON.parse(localStorage.getItem(PREFS_KEY) || '{}') }; } catch { return def; }
}

const listeners = {};

export const store = {
  prefs: loadPrefs(),
  on(evt, fn) { (listeners[evt] ||= new Set()).add(fn); return () => listeners[evt].delete(fn); },
  emit(evt, payload) { listeners[evt]?.forEach((fn) => { try { fn(payload); } catch (e) { console.error(e); } }); },
  setPref(key, value) {
    this.prefs[key] = value;
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(this.prefs)); } catch { /* private mode */ }
    this.emit('prefs', { key, value });
  },
  // The console has a single administrator (HTTP basic auth at the edge), so every control is allowed.
  can() { return true; },
};
store.prefs.role = 'admin';
