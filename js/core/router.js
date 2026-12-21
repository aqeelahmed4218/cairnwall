// Hash router with lazy-loaded page modules.

export const ROUTES = [
  { path: 'overview', module: 'overview', title: 'Overview', nav: 'overview' },
  { path: 'live', module: 'live', title: 'Live Monitor', nav: 'live' },
  { path: 'traffic', module: 'traffic', title: 'Traffic Analytics', nav: 'traffic' },
  { path: 'learning', module: 'learning', title: 'Learning & Model', nav: 'learning' },
  { path: 'incidents', module: 'incidents', title: 'Incidents', nav: 'incidents' },
  { path: 'incidents/:id', module: 'incidents', title: 'Incident', nav: 'incidents' },
  { path: 'ai', module: 'ai', title: 'Waymark AI', nav: 'ai' },
  { path: 'posture', module: 'posture', title: 'Posture & OWASP', nav: 'posture' },
  { path: 'engine', module: 'engine', title: 'Engine & Rules', nav: 'engine' },
  { path: 'rules/new', module: 'rule-editor', title: 'Rule Builder', nav: 'rulebuilder' },
  { path: 'health', module: 'health', title: 'System Health', nav: 'health' },
  { path: 'reports', module: 'reports', title: 'Reports', nav: 'reports' },
  { path: 'settings', module: 'settings', title: 'Settings', nav: 'settings' },
  { path: 'docs', module: 'docs', title: 'Documentation', nav: 'docs' },
];

export function parseHash(hash = location.hash) {
  const raw = hash.replace(/^#\/?/, '') || 'overview';
  const [pathPart, qs = ''] = raw.split('?');
  const query = Object.fromEntries(new URLSearchParams(qs));
  const segs = pathPart.split('/').filter(Boolean);
  for (const r of ROUTES) {
    const rs = r.path.split('/');
    if (rs.length !== segs.length) continue;
    const params = {};
    let ok = true;
    rs.forEach((s, i) => { if (s.startsWith(':')) params[s.slice(1)] = decodeURIComponent(segs[i]); else if (s !== segs[i]) ok = false; });
    if (ok) return { route: r, params, query, path: pathPart };
  }
  return { route: null, params: {}, query, path: pathPart };
}

export function navigate(path, query) {
  const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '')).toString() : '';
  const next = `#/${path}${qs && qs !== '?' ? qs : ''}`;
  if (location.hash === next) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else location.hash = next;
}

/** Replace query string without re-rendering (keeps deep links shareable). */
export function setQuery(query) {
  const { path } = parseHash();
  const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v != null && v !== '' && v !== 'all')).toString();
  history.replaceState(null, '', `#/${path}${qs ? '?' + qs : ''}`);
}
