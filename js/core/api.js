// Client for the Cairnwall control-plane API (real engine). Relative to the console URL, so it works
// both at http://127.0.0.1:9000/ and behind Caddy at /cairnwall/. On static hosting (Netlify) there is
// no API and every page falls back to a "not connected" state.

import { esc } from './util.js';
import { icon } from '../ui/icons.js';

const BASE = new URL('api/', location.href.split('#')[0]).href;

async function req(method, path, body) {
  const opts = { method, cache: 'no-store', headers: {} };
  if (method !== 'GET') {
    opts.headers['X-Cairnwall-Client'] = 'console';
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body || {});
  }
  const r = await fetch(BASE + path, opts);
  const ct = r.headers.get('content-type') || '';
  if (!ct.includes('application/json')) throw Object.assign(new Error('Cairnwall engine API not available at this address'), { offline: true });
  const data = await r.json();
  if (!r.ok) throw Object.assign(new Error(data.error || `HTTP ${r.status}`), { status: r.status });
  return data;
}

export const api = {
  get: (p) => req('GET', p),
  post: (p, b) => req('POST', p, b),
  del: (p) => req('DELETE', p),
};

let _status = null;
let _probe = null;
const listeners = new Set();

/** Resolve to the /api/status payload, or null when no engine is reachable. Cached for 10 s. */
export function engineStatus(force = false) {
  if (!force && _probe && _status !== undefined && Date.now() - (_probe.t || 0) < 10000) return _probe.p;
  const p = api.get('status').then((s) => { _status = s; listeners.forEach((f) => f(s)); return s; }).catch(() => { _status = null; listeners.forEach((f) => f(null)); return null; });
  _probe = { p, t: Date.now() };
  return p;
}
export const onEngineStatus = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };
export const lastEngineStatus = () => _status;

export function notConnected(what = 'this view') {
  return `<div class="card">${`<div class="empty"><div class="empty-icon">${icon('plug', 'lg')}</div>
    <h4>No Cairnwall engine connected</h4>
    <p class="small" style="max-width:620px">${esc(what)} shows <b>real</b> data from a running Cairnwall engine (Caddy + Coraza + OWASP CRS + the local ML model).
    This copy of the console has no engine behind it (for example a static copy on Netlify), so there is nothing to show. Cairnwall never displays invented data.</p>
    <p class="small" style="max-width:620px">Run the engine and open the console it serves: locally with <code>python -m server.run</code>, then <code>http://localhost:8080/cairnwall/</code>, or on your cloud deployment at <code>/cairnwall/</code>.</p>
    <a class="btn" href="#/docs?tab=engine">How the engine works</a></div>`}</div>`;
}

export const CAT_LABEL = {
  sqli: 'SQL injection', xss: 'Cross-site scripting', traversal: 'Path traversal', rfi: 'Remote file inclusion', cmdi: 'Command injection',
  ssrf: 'SSRF', jndi: 'Log4Shell / JNDI', java: 'Java attack', ssti: 'Template injection', php: 'PHP injection', scanner: 'Scanner',
  protocol: 'Protocol violation', 'protocol-attack': 'Protocol attack', generic: 'Generic attack', session: 'Session fixation',
  custom: 'Custom rule', blocklist: 'Blocked source', anomaly: 'Anomalous', benign: 'Benign',
};
export const LABEL_CATS = ['sqli', 'xss', 'traversal', 'cmdi', 'ssrf', 'jndi', 'ssti', 'rfi', 'php', 'java', 'scanner', 'generic'];
