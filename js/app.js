// Cairnwall console entry point.

import { store } from './core/store.js';
import { parseHash } from './core/router.js';
import { renderShell, setActiveNav } from './shell.js';
import { initTooltips, errorState, skeleton, closePopovers } from './ui/components.js';
import { icon } from './ui/icons.js';
import { esc } from './core/util.js';

document.documentElement.dataset.theme = store.prefs.theme;
document.documentElement.dataset.density = store.prefs.density;

renderShell(document.getElementById('root'));
initTooltips();

let cleanup = null;
let renderToken = 0;

async function route() {
  const token = ++renderToken;
  closePopovers();
  const main = document.getElementById('main');
  const { route: r, params, query } = parseHash();
  if (typeof cleanup === 'function') { try { cleanup(); } catch (e) { console.error(e); } }
  cleanup = null;
  if (!r) {
    setActiveNav('');
    main.innerHTML = `<div class="card">${errorState({ title: 'Page not found', body: 'The page you requested does not exist.', retry: '<a class="btn primary" href="#/overview">Back to overview</a>' })}</div>`;
    document.title = 'Not found · Cairnwall';
    return;
  }
  setActiveNav(r.nav);
  document.title = `${r.title} · Cairnwall WAF`;
  main.innerHTML = `<div class="page-enter">${skeleton(1, 30)}<div class="grid g-4 mt-4">${'<div class="card pad">' + skeleton(3) + '</div>'.repeat(1)}${'<div class="card pad">' + skeleton(3) + '</div>'}${'<div class="card pad">' + skeleton(3) + '</div>'}${'<div class="card pad">' + skeleton(3) + '</div>'}</div></div>`;
  try {
    const mod = await import(`./pages/${r.module}.js`);
    if (token !== renderToken) return;
    main.innerHTML = '';
    const wrap = document.createElement('div');
    wrap.className = 'page-enter';
    main.appendChild(wrap);
    cleanup = mod.render(wrap, { params, query }) || null;
    main.focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  } catch (e) {
    console.error(e);
    if (token !== renderToken) return;
    main.innerHTML = `<div class="card">${errorState({ title: 'This view failed to load', body: esc(e.message), retry: `<button class="btn" onclick="location.reload()">${icon('refresh')}Reload</button>` })}</div>`;
  }
}

window.addEventListener('hashchange', route);
route();
