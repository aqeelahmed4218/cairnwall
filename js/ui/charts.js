// Lightweight SVG chart kit (no dependencies).
// Rules followed: one y-axis per chart, thin marks, recessive grid, hover layer on every plot,
// categorical colours assigned in fixed order via CSS variables, text in ink tokens.

import { esc, compact, hhmm, fmt } from '../core/util.js';
import { chartTip } from './components.js';
import { COUNTRIES } from '../data/catalog.js';

function niceMax(v) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
}

/** Mount a responsive chart; draw(width) must return {html, bind?(svgRoot)} */
export function mountChart(el, draw) {
  let lastW = 0;
  const render = () => {
    const w = Math.max(200, Math.floor(el.clientWidth));
    if (w === lastW) return;
    lastW = w;
    const out = draw(w);
    el.innerHTML = out.html;
    out.bind?.(el);
  };
  render();
  const ro = new ResizeObserver(() => render());
  ro.observe(el);
  return () => ro.disconnect();
}

export function legend(series, { line = false } = {}) {
  return `<div class="legend">${series.map((s) => `<span class="legend-item ${line ? 'line' : ''}"><span class="sw" style="background:${s.color}"></span>${esc(s.label)}</span>`).join('')}</div>`;
}

/**
 * Time-series line/area chart with crosshair tooltip.
 * opts: { data:[{t,...}], series:[{key,label,color}], height=220, area=true, yFmt, xFmt, yMax }
 */
export function timeSeries(el, opts) {
  const { data, series, height = 220, area = true, yFmt = compact, xFmt = hhmm, tipTitle = (d) => new Date(d.t).toLocaleString('en-US', { weekday: 'short', hour: '2-digit', minute: '2-digit' }) } = opts;
  return mountChart(el, (w) => {
    const m = { l: 46, r: 12, t: 10, b: 26 };
    const iw = w - m.l - m.r, ih = height - m.t - m.b;
    const max = opts.yMax ?? niceMax(Math.max(1, ...data.flatMap((d) => series.map((s) => d[s.key] || 0))) * 1.08);
    const x = (i) => m.l + (data.length <= 1 ? 0 : (i / (data.length - 1)) * iw);
    const y = (v) => m.t + ih - (v / max) * ih;
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max);
    const xTickEvery = Math.max(1, Math.round(data.length / Math.max(3, Math.floor(iw / 90))));
    let svg = `<svg width="${w}" height="${height}" role="img" aria-label="${esc(series.map((s) => s.label).join(', '))} over time">`;
    svg += ticks.map((v) => `<line class="gridline" x1="${m.l}" x2="${w - m.r}" y1="${y(v)}" y2="${y(v)}"/><text x="${m.l - 8}" y="${y(v) + 4}" text-anchor="end">${yFmt(v)}</text>`).join('');
    svg += data.map((d, i) => (i % xTickEvery === 0 ? `<text x="${x(i)}" y="${height - 6}" text-anchor="middle">${xFmt(d.t)}</text>` : '')).join('');
    svg += `<line class="baseline" x1="${m.l}" x2="${w - m.r}" y1="${y(0)}" y2="${y(0)}"/>`;
    series.forEach((s) => {
      const pts = data.map((d, i) => `${x(i).toFixed(1)},${y(d[s.key] || 0).toFixed(1)}`);
      if (area) svg += `<path d="M${pts[0]} L${pts.join(' L')} L${x(data.length - 1)},${y(0)} L${x(0)},${y(0)} Z" fill="${s.color}" fill-opacity="${series.length > 1 ? 0.08 : 0.14}"/>`;
      svg += `<path d="M${pts.join(' L')}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" ${s.dash ? 'stroke-dasharray="4 4"' : ''}/>`;
    });
    svg += `<line class="crosshair" data-ch x1="0" x2="0" y1="${m.t}" y2="${m.t + ih}" style="display:none"/>`;
    svg += series.map((s, k) => `<circle data-dot="${k}" r="4" fill="${s.color}" stroke="var(--surface)" stroke-width="2" style="display:none"/>`).join('');
    svg += `<rect class="hit" x="${m.l}" y="${m.t}" width="${iw}" height="${ih}" data-hit/>`;
    svg += '</svg>';
    return {
      html: svg,
      bind(root) {
        const hit = root.querySelector('[data-hit]'); const ch = root.querySelector('[data-ch]');
        const dots = [...root.querySelectorAll('[data-dot]')];
        hit.addEventListener('mousemove', (e) => {
          const bx = hit.getBoundingClientRect();
          const i = Math.max(0, Math.min(data.length - 1, Math.round(((e.clientX - bx.left) / bx.width) * (data.length - 1))));
          const d = data[i];
          ch.setAttribute('x1', x(i)); ch.setAttribute('x2', x(i)); ch.style.display = '';
          dots.forEach((dot, k) => { dot.setAttribute('cx', x(i)); dot.setAttribute('cy', y(d[series[k].key] || 0)); dot.style.display = ''; });
          chartTip.show(`<div class="tt-title">${esc(tipTitle(d))}</div>${series.map((s) => `<div class="tt-row"><span><span class="sw" style="background:${s.color}"></span>${esc(s.label)}</span><b>${(opts.tipFmt || fmt)(d[s.key] || 0)}</b></div>`).join('')}`, e.clientX, e.clientY);
        });
        hit.addEventListener('mouseleave', () => { ch.style.display = 'none'; dots.forEach((d) => (d.style.display = 'none')); chartTip.hide(); });
        if (opts.onClick) hit.addEventListener('click', (e) => { const bx = hit.getBoundingClientRect(); const i = Math.round(((e.clientX - bx.left) / bx.width) * (data.length - 1)); opts.onClick(data[i]); });
      },
    };
  });
}

/**
 * Vertical bar chart (optionally stacked) with per-mark tooltips.
 * opts: { data:[{label, ...values}], series:[{key,label,color}], height=200, stacked=false, yFmt, onClick }
 */
export function barChart(el, opts) {
  const { data, series, height = 200, stacked = false, yFmt = compact } = opts;
  return mountChart(el, (w) => {
    const m = { l: 42, r: 8, t: 10, b: 26 };
    const iw = w - m.l - m.r, ih = height - m.t - m.b;
    const totals = data.map((d) => (stacked ? series.reduce((s, x) => s + (d[x.key] || 0), 0) : Math.max(...series.map((x) => d[x.key] || 0))));
    const max = niceMax(Math.max(1, ...totals) * 1.05);
    const y = (v) => m.t + ih - (v / max) * ih;
    const band = iw / data.length;
    const groupW = Math.min(46, band * 0.66);
    const barW = stacked ? groupW : Math.max(3, (groupW - (series.length - 1) * 2) / series.length);
    const labelEvery = Math.max(1, Math.ceil(data.length / Math.floor(iw / 48)));
    let svg = `<svg width="${w}" height="${height}" role="img">`;
    [0, 0.25, 0.5, 0.75, 1].forEach((f) => { const v = f * max; svg += `<line class="gridline" x1="${m.l}" x2="${w - m.r}" y1="${y(v)}" y2="${y(v)}"/><text x="${m.l - 8}" y="${y(v) + 4}" text-anchor="end">${yFmt(v)}</text>`; });
    data.forEach((d, i) => {
      const cx = m.l + band * i + band / 2;
      let acc = 0;
      series.forEach((s, k) => {
        const v = d[s.key] || 0;
        if (!v) return;
        let bx, by, bh;
        if (stacked) { bx = cx - groupW / 2; by = y(acc + v); bh = y(acc) - y(acc + v) - (acc > 0 ? 2 : 0); acc += v; }
        else { bx = cx - groupW / 2 + k * (barW + 2); by = y(v); bh = y(0) - y(v); }
        const r = Math.min(4, barW / 2, Math.max(0, bh) / 2);
        const tip = `<div class="tt-title">${esc(d.tipLabel || d.label)}</div><div class="tt-row"><span><span class="sw" style="background:${s.color}"></span>${esc(s.label)}</span><b>${fmt(v)}</b></div>`;
        // Rounded data-end, square at baseline
        const hgt = Math.max(1, bh);
        svg += `<path class="bar" data-i="${i}" data-tip-html="${esc(tip)}" fill="${s.color}" d="M${bx},${by + hgt} V${by + r} Q${bx},${by} ${bx + r},${by} H${bx + barW - r} Q${bx + barW},${by} ${bx + barW},${by + r} V${by + hgt} Z" ${opts.onClick ? 'style="cursor:pointer"' : ''}/>`;
      });
      if (i % labelEvery === 0) svg += `<text x="${cx}" y="${height - 7}" text-anchor="middle">${esc(d.label)}</text>`;
    });
    svg += `<line class="baseline" x1="${m.l}" x2="${w - m.r}" y1="${y(0)}" y2="${y(0)}"/></svg>`;
    return { html: svg, bind(root) { if (opts.onClick) root.querySelectorAll('.bar').forEach((b) => b.addEventListener('click', () => opts.onClick(data[+b.dataset.i]))); } };
  });
}

/** Donut chart (returns HTML string). items:[{label,value,color,href?}] */
export function donut(items, { size = 160, thickness = 22, centerValue = '', centerLabel = '' } = {}) {
  const total = items.reduce((s, i) => s + i.value, 0) || 1;
  const r = (size - thickness) / 2, c = size / 2, circ = 2 * Math.PI * r;
  let offset = 0;
  const gap = items.length > 1 ? 2 : 0;
  const arcs = items.map((it) => {
    const len = (it.value / total) * circ;
    const dash = Math.max(0, len - gap);
    const tip = `<div class="tt-title">${esc(it.label)}</div><div class="tt-row"><span>${fmt(it.value)}</span><b>${((it.value / total) * 100).toFixed(1)}%</b></div>`;
    const s = `<circle class="slice" cx="${c}" cy="${c}" r="${r}" fill="none" stroke="${it.color}" stroke-width="${thickness}" stroke-dasharray="${dash} ${circ - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${c} ${c})" data-tip-html="${esc(tip)}"/>`;
    offset += len;
    return s;
  }).join('');
  return `<div class="ring-wrap" style="width:${size}px;height:${size}px"><svg width="${size}" height="${size}" role="img" aria-label="${esc(items.map((i) => `${i.label} ${i.value}`).join(', '))}">${arcs}</svg>
    <div class="ring-label">${centerValue ? `<div class="ring-value" style="font-size:${size / 7}px">${centerValue}</div>` : ''}${centerLabel ? `<div class="small muted">${esc(centerLabel)}</div>` : ''}</div></div>`;
}

export function donutLegend(items, total) {
  const t = total ?? items.reduce((s, i) => s + i.value, 0);
  return `<div class="col" style="gap:8px">${items.map((i) => `<div class="row small"><span class="dot" style="background:${i.color};border-radius:3px"></span><span class="grow truncate">${i.href ? `<a href="${i.href}">${esc(i.label)}</a>` : esc(i.label)}</span><b class="num">${compact(i.value)}</b><span class="subtle num" style="width:44px;text-align:right">${((i.value / (t || 1)) * 100).toFixed(1)}%</span></div>`).join('')}</div>`;
}

/** Sparkline (string). */
export function sparkline(values, { w = 120, h = 28, color = 'var(--s1)', area = true } = {}) {
  if (!values.length) return '';
  const max = Math.max(...values, 1), min = Math.min(...values, 0);
  const x = (i) => (i / (values.length - 1)) * (w - 2) + 1;
  const y = (v) => h - 2 - ((v - min) / (max - min || 1)) * (h - 4);
  const pts = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' L');
  return `<svg width="${w}" height="${h}" aria-hidden="true">${area ? `<path d="M${pts} L${x(values.length - 1)},${h} L1,${h} Z" fill="${color}" fill-opacity=".12"/>` : ''}<path d="M${pts}" fill="none" stroke="${color}" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
}

/** Posture score ring (string). */
export function scoreRing(score, { size = 150, thickness = 12, label = 'Posture score' } = {}) {
  const r = (size - thickness) / 2, c = size / 2, circ = 2 * Math.PI * r;
  const tone = score >= 85 ? 'var(--good)' : score >= 70 ? 'var(--warning)' : 'var(--critical)';
  const word = score >= 85 ? 'Strong' : score >= 70 ? 'Fair' : 'At risk';
  return `<div class="ring-wrap" style="width:${size}px;height:${size}px" data-tip="Weighted score across application modes, rule coverage, open critical findings, exception hygiene and agent coverage.">
    <svg width="${size}" height="${size}" role="img" aria-label="${label} ${score} of 100, ${word}">
      <circle cx="${c}" cy="${c}" r="${r}" fill="none" stroke="var(--surface-3)" stroke-width="${thickness}"/>
      <circle cx="${c}" cy="${c}" r="${r}" fill="none" stroke="${tone}" stroke-width="${thickness}" stroke-linecap="round" stroke-dasharray="${(score / 100) * circ} ${circ}" transform="rotate(-90 ${c} ${c})" style="transition:stroke-dasharray .6s var(--ease)"/>
    </svg>
    <div class="ring-label"><div class="ring-value num">${score}</div><div class="small muted">${word}</div></div></div>`;
}

// ---------------------------------------------------------------------------
// World map — dot-matrix land rendered from simplified continent outlines.
// ---------------------------------------------------------------------------
const LAND = [
  // North America
  [[-168, 66], [-162, 70], [-156, 71.5], [-140, 70], [-128, 70.5], [-115, 68.5], [-95, 72], [-80, 73], [-65, 62], [-60, 55], [-56, 50], [-66, 45], [-70, 42], [-75, 38], [-76, 35], [-81, 31], [-80, 26], [-82, 25], [-84, 30], [-90, 29.5], [-97, 27], [-97, 22], [-94, 18.5], [-91, 19], [-88, 21], [-87, 16], [-83, 15], [-83, 10], [-79, 9], [-77, 8], [-80, 7], [-84, 9], [-86, 12], [-92, 14], [-96, 16], [-105, 20], [-110, 24], [-112, 30], [-117, 32.5], [-121, 35], [-124, 40], [-124, 46], [-125, 50], [-132, 55], [-140, 60], [-150, 61], [-158, 57], [-165, 60], [-168, 66]],
  // Greenland
  [[-73, 78], [-60, 82], [-30, 83], [-20, 80], [-20, 72], [-40, 65], [-44, 60], [-50, 62], [-55, 68], [-60, 75], [-73, 78]],
  // South America
  [[-78, 8], [-72, 12], [-62, 10.5], [-52, 5], [-50, 0], [-44, -2], [-35, -6], [-35, -10], [-39, -15], [-41, -22], [-48, -26], [-53, -34], [-58, -38], [-62, -40], [-65, -45], [-68, -52], [-70, -55], [-74, -50], [-75, -40], [-73, -30], [-71, -18], [-76, -14], [-81, -5], [-80, 0], [-78, 8]],
  // Eurasia
  [[-10, 36], [-9, 43], [-2, 44], [-4, 48], [2, 51], [8, 54], [9, 57], [11, 59], [5, 59], [5, 62], [14, 68], [22, 70], [30, 71], [40, 68], [45, 68], [60, 70], [70, 73], [80, 73], [100, 77], [113, 74], [130, 72], [140, 72], [160, 70], [170, 70], [180, 67], [180, 65], [170, 60], [163, 58], [160, 53], [156, 51], [150, 59], [142, 59], [135, 54], [140, 48], [135, 43], [130, 42], [129, 35], [127, 38], [126, 35], [122, 40], [118, 38], [122, 32], [121, 28], [117, 23], [110, 21], [108, 17], [109, 12], [105, 9], [103, 10], [100, 13], [100, 8], [103, 2], [101, 3], [98, 8], [98, 16], [94, 17], [92, 22], [88, 22], [85, 20], [80, 15], [78, 8], [76, 9], [73, 17], [72, 21], [67, 24], [62, 25], [57, 26], [56, 24], [59, 22], [56, 18], [52, 16], [45, 13], [43, 13], [39, 21], [35, 28], [34, 31], [35, 36], [30, 36], [27, 37], [26, 40], [29, 41], [23, 40], [22, 37], [19, 42], [13, 45], [12, 44], [16, 41], [18, 40], [15, 38], [12, 38], [10, 44], [3, 43], [0, 39], [-2, 37], [-6, 36], [-10, 36]],
  // Africa
  [[-17, 21], [-16, 28], [-10, 30], [-6, 36], [10, 37], [11, 33], [20, 31], [25, 32], [32, 31], [34, 28], [39, 18], [43, 12], [51, 12], [51, 10], [48, 5], [40, -3], [39, -8], [41, -15], [35, -24], [33, -26], [27, -34], [20, -35], [18, -32], [12, -18], [13, -10], [9, -1], [9, 4], [4, 6], [-4, 5], [-8, 4], [-13, 8], [-17, 14], [-17, 21]],
  // Australia
  [[114, -22], [114, -34], [118, -35], [124, -33], [131, -31], [138, -35], [141, -38], [147, -38], [150, -37], [153, -31], [153, -25], [146, -19], [142, -11], [136, -12], [130, -12], [126, -14], [122, -18], [114, -22]],
  // Islands
  [[-6, 50], [2, 51], [0, 53], [-2, 56], [-3, 58.5], [-6, 58], [-5, 55], [-3, 54], [-5, 52], [-6, 50]],
  [[-10, 52], [-6, 52], [-6, 55], [-8, 55.3], [-10, 54]],
  [[130, 31], [135, 34], [140, 35], [141, 38], [142, 42], [145, 44], [141, 45.5], [140, 41], [138, 37], [133, 35], [130, 34]],
  [[44, -25], [47, -25], [50, -15], [49, -12], [44, -17]],
  [[95, 5], [98, 4], [104, -2], [106, -6], [102, -4], [95, 3]],
  [[109, 1], [111, -3], [116, -4], [119, 1], [117, 7], [113, 3]],
  [[131, -1], [138, -2], [147, -6], [150, -10], [142, -9], [138, -8], [132, -4]],
  [[105, -6], [114, -7], [114, -8.5], [106, -7.5]],
  [[172, -34], [178, -38], [174, -41], [167, -46], [170, -46.5], [174, -41.5], [173, -35]],
  [[-24, 64], [-22, 66.5], [-14, 66.5], [-13, 64.5], [-18, 63.3]],
  [[120, 18], [122, 18], [126, 7], [122, 7], [120, 12]],
];
function inPoly(x, y, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i], [xj, yj] = poly[j];
    if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}
let landDots = null;
function getLandDots(step = 2.6) {
  if (landDots) return landDots;
  landDots = [];
  for (let lat = 80; lat >= -56; lat -= step) {
    for (let lon = -180; lon <= 180; lon += step) {
      if (LAND.some((p) => inPoly(lon, lat, p))) landDots.push([lon, lat]);
    }
  }
  return landDots;
}

/** points: [{code, value, label?}] → bubbles at country centroids. Returns HTML string. */
export function worldMap(points, { height = 300, home, onClickAttr = 'data-country' } = {}) {
  const W = 1000, H = 500;
  const px = (lon) => ((lon + 180) / 360) * W;
  const py = (lat) => ((84 - lat) / 144) * H;
  const max = Math.max(1, ...points.map((p) => p.value));
  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${height}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Geographic distribution of malicious traffic">`;
  svg += getLandDots().map(([lon, lat]) => `<circle class="map-dot" cx="${px(lon).toFixed(1)}" cy="${py(lat).toFixed(1)}" r="2.6"/>`).join('');
  if (home) svg += `<g data-tip="${esc(home.name)} — protected origin"><circle cx="${px(home.lon)}" cy="${py(home.lat)}" r="9" fill="var(--accent)" fill-opacity=".18"/><circle class="map-home" cx="${px(home.lon)}" cy="${py(home.lat)}" r="4.5"/></g>`;
  points.slice().sort((a, b) => b.value - a.value).forEach((p) => {
    const c = COUNTRIES[p.code]; if (!c) return;
    const r = 5 + Math.sqrt(p.value / max) * 26;
    const tip = `<div class="tt-title">${esc(c.name)}</div><div class="tt-row"><span>${esc(p.label || 'Malicious requests')}</span><b>${fmt(p.value)}</b></div>${p.extra ? `<div class="tt-row"><span>${esc(p.extra[0])}</span><b>${esc(p.extra[1])}</b></div>` : ''}`;
    svg += `<circle class="map-bubble" cx="${px(c.lon)}" cy="${py(c.lat)}" r="${r.toFixed(1)}" ${onClickAttr}="${p.code}" data-tip-html="${esc(tip)}"/>`;
  });
  svg += '</svg>';
  return svg;
}

/** Heat matrix as HTML table. rows:[{label, cells:[{value, tip}]}], cols:[labels] */
export function heatMatrix({ rows, cols, max, fmtCell = (v) => v }) {
  const m = max ?? Math.max(1, ...rows.flatMap((r) => r.cells.map((c) => c.value)));
  const steps = ['var(--q1)', 'var(--q2)', 'var(--q3)', 'var(--q4)', 'var(--q5)', 'var(--q6)', 'var(--q7)'];
  const color = (v) => (v <= 0 ? 'var(--surface-2)' : steps[Math.min(6, Math.floor((v / m) * 6.999))]);
  const ink = (v) => (v / m > 0.55 ? '#fff' : 'var(--text)');
  return `<div class="table-wrap"><table class="matrix"><thead><tr><th></th>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>
    ${rows.map((r) => `<tr><th class="rowh">${r.href ? `<a href="${r.href}">${esc(r.label)}</a>` : esc(r.label)}</th>${r.cells.map((c) => `<td class="cell num" style="background:${color(c.value)};color:${ink(c.value)}" data-tip="${esc(c.tip || '')}">${c.value ? fmtCell(c.value) : '–'}</td>`).join('')}</tr>`).join('')}
  </tbody></table></div>`;
}

export const SERIES = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s4)', 'var(--s5)', 'var(--s6)', 'var(--s7)', 'var(--s8)'];
