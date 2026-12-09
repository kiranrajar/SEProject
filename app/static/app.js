'use strict';
/* RiskByte console. Vanilla JS, no external resources, CSP-safe (no inline styles or handlers). */

// ---------- DOM helpers ----------
const NS = 'http://www.w3.org/2000/svg';
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (k === 'css') Object.assign(e.style, v);
    else if (k === 'value') e.value = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  add(e, kids); return e;
}
function s(tag, attrs, ...kids) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  add(e, kids); return e;
}
function add(e, kids) { kids.flat(Infinity).forEach(c => { if (c != null && c !== false) e.append(c instanceof Node ? c : document.createTextNode(String(c))); }); }
const $ = (q, r = document) => r.querySelector(q);

const ICONS = {
  overview: 'M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z',
  alerts: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM12 8v5M12 16h.01',
  agent: 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 15l.8 2.2 2.2.8-2.2.8L19 21l-.8-2.2-2.2-.8 2.2-.8z',
  ingest: 'M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3',
  response: 'M13 2L4 14h7l-1 8 9-12h-7z',
  watchlist: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 16a4 4 0 100-8 4 4 0 000 8zM12 12h.01',
  audit: 'M9 12l2 2 4-4M7 4h10a2 2 0 012 2v12a2 2 0 01-2 2H7a2 2 0 01-2-2V6a2 2 0 012-2z',
  team: 'M16 20v-1a4 4 0 00-4-4H6a4 4 0 00-4 4v1M9 11a4 4 0 100-8 4 4 0 000 8zM22 20v-1a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8',
  logout: 'M15 3h4a2 2 0 012 2v14a2 2 0 01-2 2h-4M10 17l5-5-5-5M15 12H3',
  search: 'M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3',
  menu: 'M4 6h16M4 12h16M4 18h16', send: 'M5 12h14M13 6l6 6-6 6', copy: 'M9 9h10v10H9zM5 15V5h10',
  check: 'M5 12l5 5L20 7', x: 'M6 6l12 12M18 6L6 18', refresh: 'M20 11a8 8 0 10-2.3 5.7M20 4v7h-7',
  block_ip: 'M12 21a9 9 0 100-18 9 9 0 000 18zM5.6 5.6l12.8 12.8', isolate_host: 'M3 5h18v11H3zM8 20h8M12 16v4',
  disable_user: 'M15 20v-1a4 4 0 00-4-4H7a4 4 0 00-4 4v1M9 11a4 4 0 100-8 4 4 0 000 8zM17 8l4 4M21 8l-4 4',
  download: 'M12 4v12M7 11l5 5 5-5M4 20h16', sample: 'M4 4h16v16H4zM8 9h8M8 13h8M8 17h5',
};
const icon = (n, size = 18) => s('svg', { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d: ICONS[n] || '' }));
const logo = (size = 24) => s('svg', { width: size, height: size, viewBox: '0 0 32 32', 'aria-hidden': 'true' },
  s('rect', { x: 1.5, y: 1.5, width: 29, height: 29, rx: 8, fill: '#0f182a', stroke: '#2a3a58' }),
  s('rect', { x: 7, y: 7, width: 8, height: 8, rx: 2, fill: '#86a8ff' }), s('rect', { x: 17, y: 7, width: 8, height: 8, rx: 2, fill: '#86a8ff', opacity: .55 }),
  s('rect', { x: 7, y: 17, width: 8, height: 8, rx: 2, fill: '#86a8ff', opacity: .55 }), s('rect', { x: 17, y: 17, width: 8, height: 8, rx: 2, fill: '#f2547a' }));

// ---------- state & API ----------
const root = document.getElementById('app');
let me = null, counts = { open: 0, pending: 0 }, chat = [], pendingQ = null, pollT = null;
const filt = { status: 'active', sev: '', q: '' };
const SEV = ['', 'Low', 'Medium', 'High', 'Critical'];
const ACT = { block_ip: 'Block IP', isolate_host: 'Isolate host', disable_user: 'Disable account' };
const TACTICS = ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Command and Control', 'Exfiltration', 'Impact'];

async function api(path, o = {}) {
  const form = o.body instanceof FormData;
  const r = await fetch('/api' + path, {
    method: o.method || 'GET', credentials: 'same-origin',
    headers: { ...(o.body && !form ? { 'Content-Type': 'application/json' } : {}), 'X-CSRF': me ? me.csrf : '' },
    body: o.body ? (form ? o.body : JSON.stringify(o.body)) : undefined,
  });
  let j = null; try { j = await r.json(); } catch { /* not JSON */ }
  if (!r.ok) {
    if (r.status === 401 && me && !o.quiet401) { me = null; toast('Your session ended. Sign in again.', true); boot(); }
    const d = j && (j.detail || j.error); throw new Error(typeof d === 'string' ? d : `Request failed (${r.status})`);
  }
  return j;
}
const can = role => me && ({ viewer: 1, analyst: 2, admin: 3 }[me.role] >= { viewer: 1, analyst: 2, admin: 3 }[role]);

// ---------- formatting ----------
const sevChip = n => h('span', { class: 'sev s' + n }, SEV[n] || n);
const riskClass = r => 'r' + (r >= 80 ? 4 : r >= 55 ? 3 : r >= 30 ? 2 : 1);
function ago(t) {
  if (!t) return 'never';
  const d = Date.now() / 1000 - t;
  if (d < 60) return 'just now'; if (d < 3600) return Math.floor(d / 60) + ' min ago'; if (d < 86400) return Math.floor(d / 3600) + ' h ago';
  return new Date(t * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}
const when = t => t ? new Date(t * 1000).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '';
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : ''), role: 'status' }, msg);
  const box = $('#toasts'); box.append(t); while (box.children.length > 3) box.firstChild.remove(); setTimeout(() => t.remove(), bad ? 6500 : 4200);
}
const errBox = m => h('div', { class: 'err', role: 'alert' }, m);
function busy(b, on, label) { if (!b) return; b.disabled = on; const t = b.querySelector('span:last-child') || b; t.textContent = on ? (label || t.textContent) : (b.dataset.l || t.textContent); }
function btn(label, attrs = {}, ic) { const b = h('button', { type: 'button', class: 'btn', ...attrs }, ic ? icon(ic, 16) : null, h('span', {}, label)); b.dataset.l = label; return b; }

function modal(title, body, opts = {}) {
  const close = () => { scrim.remove(); document.removeEventListener('keydown', esc); };
  const esc = e => { if (e.key === 'Escape') close(); };
  const box = h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title }, h('h2', {}, title), body);
  const scrim = h('div', { class: 'scrim', onclick: e => { if (e.target === scrim && !opts.sticky) close(); } }, box);
  document.body.append(scrim); document.addEventListener('keydown', esc);
  setTimeout(() => { const f = box.querySelector('input,select,textarea,button.pri'); if (f) f.focus(); }, 30);
  return close;
}

// ---------- boot / auth ----------
async function boot() {
  clearInterval(pollT);
  try {
    const st = await api('/session');
    if (st.unconfigured) return configView(st.unconfigured);
    if (st.needed) return setupView();
    if (!st.user) { me = null; return loginView(); }
    me = st.user;
    if (!location.hash || location.hash === '#/') location.hash = '#/overview'; else render();
    pollT = setInterval(refreshCounts, 30000);
  } catch { me = null; loginView(); }
}
function authShell(content) {
  const lit = { 0: 2, 1: 4, 6: 3, 7: 1 };
  root.replaceChildren(h('div', { class: 'auth' },
    h('aside', { class: 'auth-side' },
      h('div', { class: 'brand' }, logo(28), 'RiskByte'),
      h('div', {}, h('h1', {}, 'Your logs, read the way an analyst would.'),
        h('p', {}, 'RiskByte parses what your systems record, follows attacks across the MITRE ATT&CK chain, explains every alert with evidence, and waits for a person to approve any response.'),
        h('div', { class: 'chain', 'aria-hidden': 'true' }, TACTICS.slice(0, 8).map((t, i) => h('div', { class: 'cell' + (lit[i] ? ' lit c' + lit[i] : '') }, h('span', { class: 'nm' }, t))))),
      h('p', { class: 'mut' }, 'Self-hosted. No cloud APIs, no tracking, no external fonts.')),
    h('main', { class: 'auth-form' }, h('div', { class: 'box' }, content))));
}
function configView(msg) {
  authShell(h('div', {},
    h('h2', {}, 'Finish setting up this deployment'),
    h('p', { class: 'lead' }, 'This copy of RiskByte runs on serverless hosting, where the database is temporary. The administrator account therefore comes from the hosting settings, so sign-in keeps working after restarts.'),
    h('ol', { class: 'steps' },
      h('li', {}, 'On your computer, run: python scripts/new_totp_secret.py you@example.com, then scan the QR file it saves.'),
      h('li', {}, 'In the hosting settings, add RB_ADMIN_EMAIL, RB_ADMIN_PASSWORD (12+ characters) and RB_ADMIN_TOTP (the printed key).'),
      h('li', {}, 'Redeploy, then sign in with that email, password and the 6-digit code.')),
    h('p', { class: 'mut', css: { marginTop: '16px' } }, msg)));
}
function setupView() {
  const err = h('div');
  const f = h('form', { onsubmit: async e => {
    e.preventDefault(); err.replaceChildren();
    if (f.p.value !== f.p2.value) return err.append(errBox('The two passwords do not match.'));
    const b = f.querySelector('button'); busy(b, true, 'Creating…');
    try { enrolled(await api('/setup', { method: 'POST', body: { email: f.e.value, password: f.p.value } }), true); }
    catch (x) { err.append(errBox(x.message)); busy(b, false); }
  } },
    h('div', { class: 'steps-auth' }, h('i', { class: 'on' }), h('i'), h('i')),
    h('h2', {}, 'Set up RiskByte'), h('p', { class: 'lead' }, 'Create the administrator account. Two-factor sign-in is required for everyone.'),
    h('label', { class: 'f', for: 'e' }, 'Work email'), h('input', { id: 'e', name: 'e', type: 'email', required: true, autocomplete: 'username' }),
    h('label', { class: 'f', for: 'p' }, 'Password, at least 12 characters'), h('input', { id: 'p', name: 'p', type: 'password', required: true, minlength: 12, autocomplete: 'new-password' }),
    h('label', { class: 'f', for: 'p2' }, 'Repeat password'), h('input', { id: 'p2', name: 'p2', type: 'password', required: true, autocomplete: 'new-password' }),
    err, btn('Create administrator', { type: 'submit', class: 'btn pri' }));
  authShell(f);
}
function secretBlock(r) {
  const grouped = r.totp_secret.match(/.{1,4}/g).join(' ');
  const dl = () => { const a = h('a', { href: URL.createObjectURL(new Blob([`RiskByte recovery codes for ${r.email}\nEach code works once.\n\n${r.recovery_codes.join('\n')}\n`], { type: 'text/plain' })), download: 'riskbyte-recovery-codes.txt' }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
  return h('div', {},
    r.qr ? h('div', { class: 'qrwrap' }, qrCode(r.qr), h('div', {}, h('b', {}, 'Scan with your authenticator app'),
      h('p', { class: 'mut' }, 'Open Google Authenticator, Microsoft Authenticator or similar, tap Add (+), choose Scan a QR code and point your camera here.'))) : null,
    h('label', { class: 'f' }, r.qr ? 'Can\u2019t scan? Enter this key instead' : 'Add this key to your authenticator app'), h('div', { class: 'secret' }, grouped),
    h('div', { class: 'row' },
      btn('Copy key', { class: 'btn sm', onclick: () => navigator.clipboard.writeText(r.totp_secret).then(() => toast('Key copied'), () => toast('Copy failed: select the key and copy it manually', true)) }, 'copy'),
      h('a', { class: 'btn sm ghost', href: r.otpauth }, 'Open in authenticator app')),
    h('label', { class: 'f', css: { marginTop: '18px' } }, 'Recovery codes. They are shown once and each works one time.'),
    h('div', { class: 'codes' }, r.recovery_codes.map(c => h('span', {}, c))),
    btn('Download codes', { class: 'btn sm', onclick: dl }, 'download'));
}
function qrCode(rows) {
  const n = rows.length, q = 4, size = n + q * 2;
  let d = '';
  rows.forEach((row, y) => { for (let x = 0; x < n; x++) if (row[x] === '1') d += `M${x + q},${y + q}h1v1h-1z`; });
  return s('svg', { class: 'qr', viewBox: `0 0 ${size} ${size}`, width: 196, height: 196, 'shape-rendering': 'crispEdges', role: 'img', 'aria-label': 'QR code for your authenticator app' },
    s('rect', { width: size, height: size, fill: '#ffffff' }), s('path', { d, fill: '#000000' }));
}
function enrolled(r, first) {
  authShell(h('div', {},
    h('div', { class: 'steps-auth' }, h('i', { class: 'on' }), h('i', { class: 'on' }), h('i')),
    h('h2', {}, 'Turn on two-factor sign-in'), h('p', { class: 'lead' }, 'Scan the QR code with your authenticator app to link it to this account, then save your recovery codes.'),
    secretBlock(r), h('div', { css: { height: '20px' } }),
    btn(first ? 'I saved them, continue to sign in' : 'Continue', { class: 'btn pri', onclick: loginView })));
}
function loginView() {
  const err = h('div');
  const f = h('form', { onsubmit: async e => {
    e.preventDefault(); err.replaceChildren(); const b = f.querySelector('button[type=submit]'); busy(b, true, 'Signing in…');
    try { await api('/login', { method: 'POST', body: { email: f.e.value, password: f.p.value, code: f.c.value } }); await boot(); }
    catch (x) { err.append(errBox(x.message === 'Invalid credentials' ? 'That email, password or code is not right. After 5 failed tries the account locks for 5 minutes.' : x.message)); busy(b, false); b.lastChild.textContent = 'Sign in'; }
  } },
    h('h2', {}, 'Sign in'), h('p', { class: 'lead' }, 'Use your email, password and the 6-digit code from your authenticator app.'),
    h('label', { class: 'f', for: 'e' }, 'Email'), h('input', { id: 'e', name: 'e', type: 'email', required: true, autocomplete: 'username' }),
    h('label', { class: 'f', for: 'p' }, 'Password'), h('input', { id: 'p', name: 'p', type: 'password', required: true, autocomplete: 'current-password' }),
    h('label', { class: 'f', for: 'c' }, 'Authenticator code or recovery code'), h('input', { id: 'c', name: 'c', required: true, inputmode: 'numeric', autocomplete: 'one-time-code', class: 'otp', maxlength: 12 }),
    err, btn('Sign in', { type: 'submit', class: 'btn pri' }));
  authShell(f); setTimeout(() => f.e.focus(), 30);
}

// ---------- shell & routing ----------
const PAGES = {
  overview: ['Overview', 'overview', pOverview], alerts: ['Alerts', 'alerts', pAlerts], agent: ['Agent', 'agent', pAgent],
  ingest: ['Ingest logs', 'ingest', pIngest], response: ['Response', 'response', pResponse], watchlist: ['Watchlist', 'watchlist', pWatchlist],
  audit: ['Audit trail', 'audit', pAudit], team: ['Team', 'team', pTeam, 'admin'],
};
window.addEventListener('hashchange', () => { if (me) render(); });
document.addEventListener('keydown', e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement && document.activeElement.tagName);
  if (me && ((e.key === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !typing))) { const a = $('#ask'); if (a) { e.preventDefault(); a.focus(); } }
});
function render() {
  if (!me) return boot();
  const [page, arg] = (location.hash.replace(/^#\/?/, '') || 'overview').split('/');
  const P = PAGES[page] && (!PAGES[page][3] || can(PAGES[page][3])) ? PAGES[page] : PAGES.overview;
  const key = Object.keys(PAGES).find(k => PAGES[k] === P);
  const rail = h('nav', { class: 'rail', 'aria-label': 'Main' },
    h('div', { class: 'brand' }, logo(26), 'RiskByte'),
    Object.entries(PAGES).filter(([, v]) => !v[3] || can(v[3])).map(([k, v]) => h('a', { class: 'navi' + (k === key ? ' on' : ''), href: '#/' + k, 'aria-current': k === key ? 'page' : null },
      icon(v[1]), v[0], k === 'alerts' ? h('span', { class: 'badge', id: 'b-alerts' }, counts.open || '') : k === 'response' ? h('span', { class: 'badge' + (counts.pending ? ' hot' : ''), id: 'b-resp' }, counts.pending || '') : null)),
    h('div', { class: 'grow' }),
    h('div', { class: 'who' }, h('span', { class: 'em', title: me.email }, me.email), h('span', { class: 'mut' }, me.role[0].toUpperCase() + me.role.slice(1)),
      btn('Sign out', { class: 'btn ghost sm', onclick: async () => { try { await api('/logout', { method: 'POST' }); } catch { /* already gone */ } me = null; chat = []; location.hash = ''; boot(); } }, 'logout')));
  const ask = h('form', { class: 'askbar', role: 'search', onsubmit: e => { e.preventDefault(); const v = ask.q.value.trim(); if (!v) return; pendingQ = v; ask.q.value = ''; if (key === 'agent') render(); else location.hash = '#/agent'; } },
    icon('agent', 16), h('input', { id: 'ask', name: 'q', placeholder: 'Ask the agent: “what should I do first?”', autocomplete: 'off', 'aria-label': 'Ask the agent' }), h('kbd', {}, '/'));
  const page_ = h('div', { class: 'page' });
  root.replaceChildren(h('div', { class: 'shell' }, rail,
    h('div', { class: 'main' },
      h('header', { class: 'top' }, h('button', { class: 'btn ghost menu-btn', type: 'button', 'aria-label': 'Menu', onclick: () => rail.classList.toggle('open') }, icon('menu')),
        h('span', { class: 'title' }, P[0]), ask),
      page_)));
  rail.addEventListener('click', e => { if (e.target.closest('a')) rail.classList.remove('open'); });
  Promise.resolve(P[2](page_, arg)).catch(e => page_.append(h('div', { class: 'card' }, errBox(e.message))));
  refreshCounts();
}
async function refreshCounts() {
  if (!me) return;
  try {
    const k = await api('/kpis'); counts = { open: k.open, pending: k.pending_actions };
    const a = $('#b-alerts'), r = $('#b-resp');
    if (a) a.textContent = counts.open || ''; if (r) { r.textContent = counts.pending || ''; r.className = 'badge' + (counts.pending ? ' hot' : ''); }
  } catch { /* handled in api */ }
}

// ---------- charts ----------
const tip = () => $('#tip');
function showTip(e, text) { const t = tip(); t.textContent = text; t.style.display = 'block'; t.style.left = Math.min(e.clientX + 14, innerWidth - 220) + 'px'; t.style.top = (e.clientY + 14) + 'px'; }
const hideTip = () => { tip().style.display = 'none'; };
function timeline(data) {
  const W = 720, H = 190, pl = 30, pb = 24, pt = 8, n = data.length;
  if (!n) return h('div', { class: 'empty' }, 'No timestamps to chart yet.');
  const max = Math.max(1, ...data.map(d => d.events)), bw = (W - pl) / n, y = v => pt + (H - pt - pb) * (1 - v / max);
  const g = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Events over time, with events tied to alerts highlighted' });
  [0, .5, 1].forEach(f => { const v = Math.round(max * f); g.append(s('line', { x1: pl, x2: W, y1: y(v), y2: y(v), stroke: '#1f2c44' }), s('text', { x: pl - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'ax' }, v)); });
  data.forEach((d, i) => {
    const x = pl + i * bw + 1.5, w = Math.max(2, bw - 3);
    const grp = s('g', { onmousemove: e => showTip(e, `${when(d.t)}\n${plural(d.events, 'event')}, ${d.flagged} tied to alerts`), onmouseleave: hideTip });
    grp.append(s('rect', { x: x - 1.5, y: pt, width: bw, height: H - pt - pb, fill: 'transparent' }));
    if (d.events) grp.append(s('rect', { x, y: y(d.events), width: w, height: Math.max(1, H - pb - y(d.events)), rx: 2, fill: '#33466c' }));
    if (d.flagged) grp.append(s('rect', { x, y: y(d.flagged), width: w, height: Math.max(2, H - pb - y(d.flagged)), rx: 2, fill: '#f08b4c' }));
    g.append(grp);
  });
  [0, Math.floor(n / 2), n - 1].forEach((i, k) => g.append(s('text', { x: pl + i * bw + (k === 2 ? bw : 0), y: H - 6, 'text-anchor': ['start', 'middle', 'end'][k], class: 'ax' },
    new Date(data[i].t * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }))));
  return h('div', { class: 'chart' }, g);
}
function ring(v) {
  const r = 50, c = 2 * Math.PI * r, col = ['', '#8fb3d9', '#e6c15a', '#f08b4c', '#f2547a'][v >= 80 ? 4 : v >= 55 ? 3 : v >= 30 ? 2 : 1];
  return h('div', { class: 'ring' }, s('svg', { width: 118, height: 118, viewBox: '0 0 118 118', 'aria-hidden': 'true' },
    s('circle', { cx: 59, cy: 59, r, fill: 'none', stroke: '#1f2c44', 'stroke-width': 8 }),
    s('circle', { cx: 59, cy: 59, r, fill: 'none', stroke: col, 'stroke-width': 8, 'stroke-linecap': 'round', 'stroke-dasharray': `${c * v / 100} ${c}`, transform: 'rotate(-90 59 59)' })),
    h('div', { class: 'v' }, h('b', { class: riskClass(v) }, v), h('span', {}, 'risk / 100')));
}
function chain(tactics) {
  const lit = tactics.filter(t => t.alerts).length;
  return h('div', {},
    h('div', { class: 'chain' }, tactics.map(t => h('div', { class: 'cell' + (t.alerts ? ' lit c' + t.severity : ''), title: t.techniques.length ? t.techniques.join(', ') : 'Nothing observed' },
      h('span', { class: 'nm' }, t.tactic), h('span', { class: 'n' }, t.alerts || '–')))),
    h('div', { class: 'chain-foot' }, h('span', {}, 'Earlier in an attack'), h('span', {}, `${lit} of 12 tactics observed in open alerts`), h('span', {}, 'Later in an attack')));
}

// ---------- overview ----------
async function pOverview(el) {
  const o = await api('/overview'); const p = o.posture;
  const LV = { calm: 'Calm', guarded: 'Guarded', elevated: 'Elevated', high: 'High', severe: 'Severe' };
  const actions = h('div', { class: 'row actions' });
  if (o.events === 0) {
    if (can('admin')) actions.append(btn('Load sample data', { class: 'btn pri', onclick: e => loadSamples(e.currentTarget) }, 'sample'));
    if (can('analyst')) actions.append(h('a', { class: 'btn', href: '#/ingest' }, icon('ingest', 16), 'Upload logs'));
  } else {
    if (p.top.length) actions.append(h('a', { class: 'btn pri', href: '#/alerts/' + p.top[0] }, 'Open the riskiest alert'));
    if (can('analyst')) actions.append(btn('Run triage again', { onclick: async e => { const b = e.currentTarget; busy(b, true, 'Triaging…'); try { const r = await api('/agent/triage', { method: 'POST' }); toast(`Triaged ${plural(r.triaged, 'alert')}. ${r.proposed ? plural(r.proposed, 'new action') + ' proposed.' : 'No new actions needed.'}`); render(); } catch (x) { toast(x.message, true); busy(b, false); b.lastChild.textContent = b.dataset.l; } } }, 'refresh'));
    if (counts.pending || o.pending_actions) actions.append(h('a', { class: 'btn ghost', href: '#/response' }, `Review ${plural(o.pending_actions, 'pending action')}`));
  }
  const hero = h('section', { class: 'card hero lv-' + p.level },
    h('div', { class: 'lvl' }, h('span', { class: 'pulse' }), 'Threat level ', h('b', {}, LV[p.level])),
    h('h1', {}, p.headline),
    p.points.length ? h('ul', { class: 'brief' }, p.points.map(t => h('li', {}, t))) : null, actions,
    h('div', { class: 'stats' }, [[o.open, 'open alerts'], [o.events.toLocaleString(), 'events analysed'], [o.files, 'files ingested'], [o.pending_actions, 'awaiting approval'], [ago(o.last_ingest), 'last ingest']]
      .map(([v, l]) => h('div', { class: 'stat' }, h('b', {}, v), h('span', {}, l)))));
  const maxR = Math.max(1, ...o.sources.map(x => x.risk));
  const sources = h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', {}, 'Who is behind it'), h('span', { class: 'sub' }, 'by highest risk')),
    o.sources.length ? h('div', { class: 'srcs' }, o.sources.map(x => h('div', { class: 'src' },
      h('div', {}, h('a', { class: 'mono', href: '#/agent', onclick: () => { pendingQ = 'Tell me about ' + x.ip; } }, x.ip),
        h('div', { class: 'mut' }, `${plural(x.alerts, 'alert')} · ${x.internet ? 'internet' : 'internal'}`)),
      h('div', { class: 'bar' }, h('i', { class: 'b' + x.severity, css: { width: Math.round(100 * x.risk / maxR) + '%' } })),
      h('b', { class: riskClass(x.risk) }, x.risk)))) : h('div', { class: 'empty' }, 'Sources appear here once alerts fire.'));
  const recent = h('section', { class: 'card flat' }, h('div', { class: 'card-h', css: { padding: '18px 20px 0' } }, h('h2', {}, 'Riskiest open alerts'), h('a', { class: 'end', href: '#/alerts' }, 'All alerts')),
    o.recent.length ? h('div', { class: 'alist' }, o.recent.map(a => alertItem(a))) : h('div', { class: 'empty' }, 'Nothing open.'));
  const act = h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', {}, 'Activity'), h('div', { class: 'legend end' }, h('span', {}, h('i', { class: 'e' }), 'All events'), h('span', {}, h('i', { class: 'fl' }), 'Tied to alerts'))),
    timeline(o.timeline),
    o.feeds.length ? h('div', { class: 'row', css: { marginTop: '14px' } }, h('span', { class: 'mut' }, 'Feeds'), o.feeds.map(f => h('span', { class: 'tag' }, `${f.source} ${f.n.toLocaleString()}`))) : null);
  el.append(h('div', { class: 'stack' },
    h('div', { class: 'grid g-hero' }, hero, sources),
    h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', {}, 'Attack chain'), h('span', { class: 'sub' }, 'MITRE ATT&CK tactics seen in open alerts, coloured by worst severity')), chain(o.tactics)),
    h('div', { class: 'grid g-2' }, act, recent)));
}
async function loadSamples(b) {
  busy(b, true, 'Loading…');
  try { const r = await api('/demo', { method: 'POST' }); toast(`Loaded ${r.events} sample events. ${plural(r.alerts_created, 'alert')} raised, ${plural(r.actions_proposed, 'action')} proposed by the agent.`); location.hash = '#/overview'; render(); }
  catch (x) { toast(x.message, true); busy(b, false); b.lastChild.textContent = b.dataset.l; }
}
function alertItem(a, sel, onclick) {
  return h(onclick ? 'button' : 'a', { class: 'aitem' + (sel ? ' sel' : '') + (a.status === 'closed' ? ' closed' : ''), href: onclick ? null : '#/alerts/' + a.id, type: onclick ? 'button' : null, onclick },
    h('span', { class: 'riskn ' + riskClass(a.risk), title: 'Risk score' }, a.risk),
    h('span', { css: { minWidth: 0 } }, h('div', { class: 'tt' }, a.title),
      h('div', { class: 'meta' }, h('span', {}, '#' + a.id), a.src_ip ? h('span', { class: 'mono' }, a.src_ip) : null, a.technique && a.technique.name ? h('span', {}, a.technique.name) : null,
        a.count > 1 ? h('span', {}, plural(a.count, 'event')) : null, a.assignee ? h('span', {}, '→ ' + a.assignee.split('@')[0]) : null)),
    h('span', { class: 'row', css: { gap: '8px', justifyContent: 'flex-end' } }, sevChip(a.severity), a.status !== 'open' ? h('span', { class: 'st ' + a.status }, a.status) : null));
}

// ---------- alerts ----------
async function pAlerts(el, arg) {
  const sel = arg ? Number(arg) : null;
  const all = await api('/alerts');
  const list = h('div', { class: 'alist' }), det = h('section', { class: 'card flat', id: 'detail' });
  const grid = h('div', { class: 'grid g-split' + (sel ? ' has-sel' : '') });
  const draw = () => {
    const ql = filt.q.toLowerCase();
    const rows = all.filter(a => (filt.status === 'all' || (filt.status === 'active' ? a.status !== 'closed' : a.status === filt.status)) && (!filt.sev || String(a.severity) === filt.sev) &&
      (!ql || [a.title, a.src_ip, a.mitre, a.rule, a.target_user, a.target_host, '#' + a.id, a.technique && a.technique.name].join(' ').toLowerCase().includes(ql)));
    list.replaceChildren(...(rows.length ? rows.map(a => alertItem(a, a.id === sel)) : [h('div', { class: 'empty' }, all.length ? 'No alerts match these filters.' : h('div', {}, h('b', {}, 'No alerts yet'), 'Upload logs and the agent will triage them here.', h('div', { class: 'row' }, h('a', { class: 'btn', href: '#/ingest' }, 'Ingest logs'))))]));
    cnt.textContent = `${rows.length} of ${all.length}`;
  };
  const cnt = h('span', { class: 'mut' });
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Status filter' }, [['active', 'Active'], ['investigating', 'Investigating'], ['closed', 'Closed'], ['all', 'All']].map(([k, l]) =>
    h('button', { type: 'button', class: filt.status === k ? 'on' : '', 'aria-pressed': String(filt.status === k), onclick: e => { filt.status = k; seg.querySelectorAll('button').forEach(b => { b.className = ''; b.setAttribute('aria-pressed', 'false'); }); e.currentTarget.className = 'on'; e.currentTarget.setAttribute('aria-pressed', 'true'); draw(); } }, l)));
  const sevSel = h('select', { 'aria-label': 'Severity', css: { width: 'auto', margin: 0, padding: '7px 30px 7px 10px' }, onchange: e => { filt.sev = e.target.value; draw(); } },
    h('option', { value: '' }, 'Any severity'), [4, 3, 2, 1].map(n => h('option', { value: String(n) }, SEV[n])));
  sevSel.value = filt.sev;
  const search = h('input', { type: 'search', placeholder: 'Filter by title, IP, user, technique', value: filt.q, 'aria-label': 'Filter alerts', oninput: e => { filt.q = e.target.value; draw(); } });
  grid.append(h('section', { class: 'card flat' }, h('div', { class: 'filters' }, search), h('div', { class: 'filters' }, seg, sevSel, h('span', { class: 'spacer' }), cnt), list), det);
  el.append(grid); draw();
  if (sel) await detail(det, sel); else det.append(h('div', { class: 'empty-det' }, icon('alerts', 34), h('b', {}, 'Select an alert'), h('span', {}, 'The agent’s verdict, evidence and response options show here.')));
}

async function detail(box, id) {
  box.replaceChildren(h('div', { class: 'empty-det' }, h('span', { class: 'typing' }, h('i'), h('i'), h('i'))));
  let d; try { d = await api('/alerts/' + id); } catch (x) { box.replaceChildren(h('div', { class: 'sect' }, errBox(x.message))); return; }
  const a = d.alert, edit = can('analyst');
  const reload = () => render();
  const narr = h('p', { class: 'narr' });
  d.summary.split(/(\[E\d+\])/).forEach(part => {
    const m = part.match(/^\[E(\d+)\]$/);
    narr.append(m ? h('button', { type: 'button', class: 'cite', title: 'Jump to evidence', onclick: () => { const r = document.getElementById('ev-' + m[1]); if (r) { r.scrollIntoView({ behavior: 'smooth', block: 'center' }); r.classList.remove('flash'); void r.offsetWidth; r.classList.add('flash'); } } }, 'E' + m[1]) : part);
  });
  const statusSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Alert status' }, ['open', 'investigating', 'closed'].map(st => h('button', {
    type: 'button', class: a.status === st ? 'on' : '', disabled: !edit, 'aria-pressed': String(a.status === st),
    onclick: async () => { try { await api(`/alerts/${id}/status`, { method: 'POST', body: { status: st } }); toast(st === 'closed' ? `Closed alert #${id}` : `Alert #${id} marked ${st}`); reload(); } catch (x) { toast(x.message, true); } },
  }, st[0].toUpperCase() + st.slice(1))));
  const respOut = h('div');
  const resp = h('div', { class: 'resp' }, Object.entries(ACT).map(([t, l]) => {
    const tgt = d.targets[t];
    return h('button', { type: 'button', class: 'btn', disabled: !edit || !tgt || a.status === 'closed', title: tgt ? `${l}: ${tgt}` : 'No target in the evidence',
      onclick: async e => { const b = e.currentTarget; b.disabled = true; try { await api(`/alerts/${id}/propose`, { method: 'POST', body: { type: t } }); toast(`Proposed: ${l.toLowerCase()} ${tgt}. Approve it in Response.`); reload(); } catch (x) { respOut.replaceChildren(errBox(x.message)); b.disabled = false; } } },
      h('span', { class: 'row', css: { gap: '8px' } }, icon(t, 16), l), h('span', { class: 't' }, tgt || 'no target'));
  }));
  const aiOut = h('div');
  const noteIn = h('textarea', { placeholder: 'What did you check? What did you find?', 'aria-label': 'New note', maxlength: 4000 });
  box.replaceChildren(
    h('div', { class: 'sect' },
      h('div', { class: 'row', css: { marginBottom: '10px' } }, sevChip(a.severity), h('span', { class: 'mut' }, `#${a.id} · ${a.rule.replace(/_/g, ' ')}`), h('span', { class: 'spacer' }), statusSeg),
      h('h2', { css: { fontSize: '22px', lineHeight: '1.25' } }, a.title),
      h('div', { class: 'row mut', css: { marginTop: '8px', fontSize: '13px' } },
        a.src_ip ? h('span', {}, 'Source ', h('span', { class: 'mono tx2' }, a.src_ip)) : null,
        a.technique ? h('span', {}, `${a.technique.id}${a.technique.name ? ' ' + a.technique.name : ''}${a.technique.tactic ? ' (' + a.technique.tactic + ')' : ''}`) : null,
        h('span', {}, `First seen ${ago(a.first_seen)}, last ${ago(a.last_seen)}`),
        h('span', {}, a.assignee ? `Assigned to ${a.assignee}` : 'Unassigned'),
        edit ? h('button', { type: 'button', class: 'btn ghost sm', onclick: async () => { try { await api(`/alerts/${id}/assign`, { method: 'POST', body: { assignee: a.assignee === me.email ? '' : me.email } }); reload(); } catch (x) { toast(x.message, true); } } }, a.assignee === me.email ? 'Unassign me' : 'Assign to me') : null)),
    h('div', { class: 'sect' }, h('div', { class: 'verdict' }, ring(d.risk),
      h('div', {}, h('h3', { css: { marginBottom: '8px' } }, 'Agent verdict: ', h('span', { class: riskClass(d.risk) }, d.verdict.label)), h('ul', { class: 'reasons' }, d.verdict.reasons.map(r => h('li', {}, r)))))),
    h('div', { class: 'sect' }, h('h3', {}, 'What happened'), narr,
      edit ? h('div', { class: 'row', css: { marginTop: '12px' } }, btn('Ask the local model for a second opinion', { class: 'btn sm ghost', onclick: async e => {
        const b = e.currentTarget; busy(b, true, 'Asking the local model…');
        try { const r = await api(`/alerts/${id}/ai`, { method: 'POST' }); aiOut.replaceChildren(h('div', { class: 'ai-out' }, r.available ? [h('b', {}, 'Local model (check it against the evidence): '), r.summary] : r.hint)); }
        catch (x) { aiOut.replaceChildren(errBox(x.message)); } busy(b, false); b.lastChild.textContent = b.dataset.l; } }, 'agent')) : null, aiOut),
    d.playbook.length ? h('div', { class: 'sect' }, h('h3', {}, 'Recommended steps'), h('ol', { class: 'steps' }, d.playbook.map(t => h('li', {}, t)))) : null,
    h('div', { class: 'sect' }, h('h3', {}, 'Respond'),
      h('p', { class: 'mut', css: { marginBottom: '12px', fontSize: '13px' } }, 'Proposals go to the Response queue. Each one needs a fresh MFA code to approve.'), resp, respOut,
      d.actions.length ? h('div', { class: 'stack', css: { gap: '6px', marginTop: '14px' } }, d.actions.map(x => h('div', { class: 'row', css: { fontSize: '13px' } },
        icon(x.type, 15), h('span', {}, `${ACT[x.type] || x.type} `, h('span', { class: 'mono' }, x.target)), h('span', { class: 'state-' + x.state }, x.state.replace(/_/g, ' ')),
        x.proposed_by === 'riskbyte-agent' ? h('span', { class: 'tag agent' }, 'proposed by agent') : h('span', { class: 'mut' }, 'by ' + x.proposed_by)))) : null),
    d.related.length ? h('div', { class: 'sect' }, h('h3', {}, 'Same source, other alerts'), h('div', { class: 'alist' }, d.related.map(r => alertItem({ ...r, src_ip: '', count: 1 })))) : null,
    h('div', { class: 'sect' }, h('div', { class: 'card-h' }, h('h3', {}, 'Evidence'), h('span', { class: 'sub' }, plural(d.events.length, 'event') + (d.events.length === 100 ? ' (first 100)' : ''))),
      h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['ID', 'Time', 'Source', 'From', 'To', 'Message'].map(t => h('th', {}, t)))),
        h('tbody', {}, d.events.map(e => h('tr', { id: 'ev-' + e.id }, h('td', { class: 'mono' }, 'E' + e.id), h('td', { class: 'mono' }, e.ts), h('td', {}, e.source), h('td', { class: 'mono' }, e.src_ip),
          h('td', { class: 'mono' }, e.dst_ip + (e.dport ? ':' + e.dport : '')), h('td', { class: 'mono msg' }, e.msg))))))),
    h('div', { class: 'sect' }, h('h3', {}, 'Notes'),
      d.notes.length ? h('div', { class: 'notes' }, d.notes.map(n => h('div', { class: 'note' }, h('div', { class: 'by' }, `${n.author} · ${when(n.ts)}`), h('div', {}, n.body)))) : h('p', { class: 'mut', css: { marginBottom: '12px' } }, 'No notes yet.'),
      edit ? h('div', {}, noteIn, btn('Add note', { class: 'btn', onclick: async () => { if (!noteIn.value.trim()) return noteIn.focus(); try { await api(`/alerts/${id}/notes`, { method: 'POST', body: { body: noteIn.value } }); toast('Note added'); reload(); } catch (x) { toast(x.message, true); } } })) : null));
}

// ---------- agent ----------
const SUGGEST = ['What should I do first?', 'Give me a summary', 'Top attackers', 'Show critical alerts', 'Which MITRE techniques are we seeing?', 'Any actions waiting for approval?', 'What can you detect?'];
async function pAgent(el) {
  const log = h('div', { class: 'log', 'aria-live': 'polite' });
  const inp = h('input', { name: 'q', placeholder: 'Ask about an alert (#12), an IP, a user, a technique (T1110)…', autocomplete: 'off', 'aria-label': 'Message the agent' });
  const draw = () => {
    log.replaceChildren(...(chat.length ? chat.map(msgView) : [h('div', { class: 'empty' }, h('div', { css: { color: 'var(--sig)', display: 'flex', justifyContent: 'center', marginBottom: '10px' } }, icon('agent', 30)),
      h('b', {}, 'Ask the RiskByte agent'), h('p', { css: { maxWidth: '56ch', margin: '0 auto 16px' } }, 'It reads your alerts, events and response queue and answers from that data, citing alert numbers. Free-form questions go to the optional local model when it is running.'),
      h('div', { class: 'chips', css: { justifyContent: 'center' } }, SUGGEST.map(t => h('button', { type: 'button', class: 'chip', onclick: () => send(t) }, t))))]));
    log.scrollTop = log.scrollHeight;
  };
  const send = async q => {
    q = (q || '').trim(); if (!q) return;
    chat.push({ me: q }, { wait: true }); draw();
    try { chat[chat.length - 1] = await api('/agent/ask', { method: 'POST', body: { question: q } }); }
    catch (x) { chat[chat.length - 1] = { answer: x.message, engine: 'error' }; }
    draw();
  };
  const form = h('form', { class: 'composer', onsubmit: e => { e.preventDefault(); const v = inp.value; inp.value = ''; send(v); } }, inp,
    h('button', { class: 'btn pri', type: 'submit', 'aria-label': 'Send' }, icon('send', 16)),
    chat.length ? btn('Clear', { class: 'btn ghost', onclick: () => { chat = []; draw(); } }) : null);
  el.append(h('section', { class: 'card flat console' }, log, form)); draw();
  if (pendingQ) { const q = pendingQ; pendingQ = null; send(q); } else inp.focus();
}
function msgView(m) {
  if (m.me) return h('div', { class: 'msg me' }, m.me);
  const ENG = { agent: 'Built-in skills', search: 'Log search', 'local-llm': 'Local model', error: 'Error' };
  const bd = h('div', { class: 'bd' });
  if (m.wait) bd.append(h('span', { class: 'typing', 'aria-label': 'Thinking' }, h('i'), h('i'), h('i')));
  else {
    bd.append(h('div', { class: 'txt' + (m.engine === 'error' ? ' err' : '') }, m.answer));
    if (m.steps && m.steps.length) bd.append(h('ol', { class: 'steps' }, m.steps.map(t => h('li', {}, t))));
    if (m.table && m.table.rows.length) bd.append(h('div', { class: 'tblw' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, m.table.cols.map(c => h('th', {}, c)))),
      h('tbody', {}, m.table.rows.map((r, i) => h('tr', {}, r.map((c, j) => h('td', { class: j === 0 && m.table.alerts ? '' : /^\d{1,3}(\.\d{1,3}){3}$/.test(String(c)) ? 'mono' : '' },
        j === 0 && m.table.alerts ? h('a', { href: '#/alerts/' + m.table.alerts[i] }, c) : c))))))));
    if (m.alerts && m.alerts.length && !m.table) bd.append(h('div', { class: 'chips' }, m.alerts.map(id => h('a', { class: 'chip', href: '#/alerts/' + id }, 'Open alert #' + id))));
    bd.append(h('div', {}, h('span', { class: 'tag' + (m.engine === 'agent' ? ' agent' : '') }, ENG[m.engine] || m.engine)));
  }
  return h('div', { class: 'msg bot' }, h('div', { class: 'av' }, logo(20)), bd);
}

// ---------- ingest ----------
async function pIngest(el) {
  const files = await api('/files');
  const res = h('div'); let chosen = null;
  const fileIn = h('input', { type: 'file', accept: '.log,.txt,.json,.ndjson,.jsonl,.csv,.gz,.zip,.eve', onchange: () => pick(fileIn.files[0]) });
  const label = h('span', { class: 'mut' }, 'JSON / NDJSON, CSV, syslog, Suricata EVE, Zeek JSON, Windows event JSON, nginx / Apache access logs, .gz and .zip. Up to 25 MB.');
  const drop = h('label', { class: 'drop', tabindex: 0, onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileIn.click(); } } },
    h('span', { css: { color: 'var(--sig)' } }, icon('ingest', 30)), h('b', {}, 'Drop a log file here or choose one'), label, fileIn);
  ['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => { if (e.dataTransfer.files[0]) pick(e.dataTransfer.files[0]); });
  const pick = f => { if (!f) return; chosen = f; label.textContent = `${f.name} · ${(f.size / 1024).toFixed(1)} KB`; go(true); };
  const go = async dry => {
    if (!chosen) return res.replaceChildren(errBox('Choose a file first.'));
    const fd = new FormData(); fd.append('file', chosen);
    res.replaceChildren(h('div', { class: 'result' }, h('span', { class: 'typing' }, h('i'), h('i'), h('i')), dry ? ' Reading the file…' : ' Ingesting and triaging…'));
    try {
      const r = await api('/upload?dry=' + (dry ? 1 : 0), { method: 'POST', body: fd });
      const kv = h('div', { class: 'kv' }, [[r.format || 'unknown', 'format'], [r.parsed, 'events parsed'], [r.failed, 'lines not understood']].concat(dry ? [] : [[r.alerts_created, 'new alerts'], [r.actions_proposed, 'actions proposed']]).map(([v, l]) => h('div', {}, h('b', {}, v), h('span', {}, l))));
      const box = h('div', { class: 'result ' + (r.failed ? 'warn' : 'good') }, kv);
      if (r.failures.length) box.append(h('details', { css: { marginTop: '12px' } }, h('summary', { class: 'mut' }, `Show the first ${r.failures.length} lines that could not be read`),
        h('ul', { class: 'mono' }, r.failures.map(x => h('li', {}, `${x.line}: ${x.reason}`)))));
      if (dry) {
        box.append(h('div', { class: 'scroll', css: { marginTop: '14px' } }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Time', 'Source', 'From', 'User', 'Message'].map(t => h('th', {}, t)))),
          h('tbody', {}, r.preview.map(e => h('tr', {}, h('td', { class: 'mono' }, e.ts), h('td', {}, e.source), h('td', { class: 'mono' }, e.src_ip), h('td', {}, e.usr), h('td', { class: 'mono msg' }, e.msg)))))),
          h('div', { class: 'row', css: { marginTop: '14px' } }, r.parsed ? btn(`Ingest ${plural(r.parsed, 'event')}`, { class: 'btn pri', onclick: () => go(false) }, 'ingest') : h('span', { class: 'err' }, 'Nothing in this file could be read, so there is nothing to ingest.')));
      } else {
        box.append(h('div', { class: 'row', css: { marginTop: '14px' } }, h('span', { class: 'mut mono' }, 'SHA-256 ' + r.sha256.slice(0, 24) + '…'), h('span', { class: 'spacer' }),
          r.alerts_touched ? h('a', { class: 'btn pri', href: '#/alerts' }, 'Review alerts') : h('span', { class: 'okm' }, 'No detection rule matched this file.')));
        chosen = null; fileIn.value = ''; refreshCounts(); hist.replaceChildren(histTable(await api('/files')));
      }
      res.replaceChildren(box);
    } catch (x) { res.replaceChildren(h('div', { class: 'result warn' }, errBox(x.message))); }
  };
  const histTable = fs => fs.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['File', 'Format', 'Parsed', 'Unreadable', 'By', 'When'].map(t => h('th', {}, t)))),
    h('tbody', {}, fs.map(f => h('tr', {}, h('td', {}, f.name), h('td', {}, f.fmt), h('td', {}, f.parsed.toLocaleString()), h('td', {}, f.failed), h('td', { class: 'mut' }, f.uploader), h('td', { class: 'mut' }, ago(f.ts))))))) : h('div', { class: 'empty' }, 'No files ingested yet.');
  const hist = h('div', {}, histTable(files));
  const side = h('div', { class: 'stack' },
    can('admin') ? h('section', { class: 'card' }, h('h2', { css: { marginBottom: '8px' } }, 'Try it with sample data'),
      h('p', { class: 'tx2', css: { marginBottom: '14px' } }, 'Five synthetic logs from one bad afternoon: SSH brute force that succeeds, password spraying, SQL injection, Log4Shell, a port scan, a Cobalt Strike beacon and a cleared Windows log.'),
      btn('Load sample data', { class: 'btn', onclick: e => loadSamples(e.currentTarget) }, 'sample')) : null,
    h('section', { class: 'card' }, h('h2', { css: { marginBottom: '8px' } }, 'What happens next'),
      h('ol', { class: 'steps' }, h('li', {}, 'Lines are parsed and anything unreadable is reported, never silently dropped.'), h('li', {}, 'Detection rules run locally and repeated matches merge into one alert.'),
        h('li', {}, 'The agent scores each alert, explains it with evidence and proposes a first response for the riskiest.'), h('li', {}, 'The original file is kept and its SHA-256 goes into the signed audit trail.'))));
  el.append(h('div', { class: 'stack' }, h('div', { class: 'grid g-2' }, h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', {}, 'Upload logs'), h('span', { class: 'sub' }, 'preview first, then ingest')),
    can('analyst') ? [drop, res] : h('p', { class: 'mut' }, 'Viewers can see ingested files but cannot upload.')), side),
    h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', {}, 'Ingested files')), hist)));
}

// ---------- response ----------
async function pResponse(el, arg) {
  const all = await api('/actions'); const view = arg === 'history' ? 'history' : 'waiting';
  const rows = all.filter(a => view === 'waiting' ? a.state === 'proposed' : a.state !== 'proposed');
  const approve = a => {
    const err = h('div'), code = h('input', { class: 'otp', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, placeholder: '000000', 'aria-label': '6-digit code' });
    let close;
    const f = h('form', { onsubmit: async e => {
      e.preventDefault(); err.replaceChildren(); const b = f.querySelector('button[type=submit]'); b.disabled = true;
      try { await api(`/actions/${a.id}/approve`, { method: 'POST', body: { code: code.value } }); close(); toast(`Approved: ${ACT[a.type].toLowerCase()} ${a.target}. Recorded in the audit trail; nothing was executed.`); render(); }
      catch (x) { err.append(errBox(x.message === 'Fresh MFA code required' ? 'That code did not work. Wait for a new code, since each one can only be used once.' : x.message)); b.disabled = false; code.select(); }
    } },
      h('p', { class: 'tx2', css: { marginBottom: '14px' } }, `${ACT[a.type]} `, h('span', { class: 'mono' }, a.target), ` for alert #${a.alert_id}. Enter a fresh code from your authenticator app to sign this decision.`),
      code, err, h('div', { class: 'row' }, btn('Cancel', { class: 'btn ghost', onclick: () => close() }), btn('Approve', { type: 'submit', class: 'btn pri' }, 'check')));
    close = modal('Approve response', f);
  };
  const list = rows.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, ['Action', 'Target', 'Alert', 'Proposed', view === 'waiting' ? '' : 'Outcome'].map(t => h('th', {}, t)))),
    h('tbody', {}, rows.map(a => h('tr', {},
      h('td', {}, h('span', { class: 'row', css: { gap: '8px', flexWrap: 'nowrap' } }, icon(a.type, 16), ACT[a.type] || a.type)),
      h('td', { class: 'mono' }, a.target),
      h('td', {}, h('a', { href: '#/alerts/' + a.alert_id }, `#${a.alert_id} ${a.alert_title || ''}`), a.reason ? h('div', { class: 'mut' }, a.reason) : null),
      h('td', {}, a.proposed_by === 'riskbyte-agent' ? h('span', { class: 'tag agent' }, icon('agent', 12), 'Agent') : h('span', { class: 'tx2' }, a.proposed_by), h('div', { class: 'mut' }, ago(a.ts))),
      h('td', {}, view === 'waiting' ? (can('analyst') ? h('div', { class: 'row', css: { justifyContent: 'flex-end', flexWrap: 'nowrap' } },
        btn('Preview', { class: 'btn sm ghost', onclick: async () => { try { toast((await api(`/actions/${a.id}/preview`)).preview); } catch (x) { toast(x.message, true); } } }),
        btn('Reject', { class: 'btn sm', onclick: async () => { try { await api(`/actions/${a.id}/reject`, { method: 'POST' }); toast('Rejected'); render(); } catch (x) { toast(x.message, true); } } }),
        btn('Approve', { class: 'btn sm pri', onclick: () => approve(a) })) : h('span', { class: 'mut' }, 'Analysts approve'))
        : h('span', {}, h('span', { class: 'state-' + a.state }, a.state === 'approved_not_executed' ? 'Approved (recorded)' : a.state), a.approved_by ? h('div', { class: 'mut' }, a.approved_by) : null))))))) :
    h('div', { class: 'empty' }, h('b', {}, view === 'waiting' ? 'Nothing waiting for approval' : 'No decisions yet'), view === 'waiting' ? 'The agent proposes responses for the riskiest alerts. You can also propose one from any alert.' : 'Approved and rejected actions will be listed here.');
  el.append(h('div', { class: 'stack' },
    h('div', { class: 'banner' }, icon('response', 18), h('span', {}, 'No firewall, EDR or directory integration is connected yet, so approving records a signed decision but does not change anything on your network. Carry out the action in your own tools after approving.')),
    h('section', { class: 'card flat' }, h('div', { class: 'filters' }, h('div', { class: 'seg' },
      h('a', { class: view === 'waiting' ? 'btn sm' : 'btn sm ghost', href: '#/response' }, `Waiting (${all.filter(a => a.state === 'proposed').length})`),
      h('a', { class: view === 'history' ? 'btn sm' : 'btn sm ghost', href: '#/response/history' }, 'History'))), list)));
}

// ---------- watchlist ----------
async function pWatchlist(el) {
  const items = await api('/iocs'); const err = h('div');
  const f = h('form', { class: 'row', css: { alignItems: 'flex-start' }, onsubmit: async e => {
    e.preventDefault(); err.replaceChildren();
    try { await api('/iocs', { method: 'POST', body: { value: f.v.value, note: f.n.value } }); toast(`Added ${f.v.value.trim()} to the watchlist`); render(); } catch (x) { err.append(errBox(x.message)); }
  } },
    h('input', { name: 'v', placeholder: 'IP address or domain', required: true, 'aria-label': 'Indicator', css: { flex: '1 1 220px', width: 'auto' } }),
    h('input', { name: 'n', placeholder: 'Why it matters (optional)', 'aria-label': 'Note', css: { flex: '2 1 260px', width: 'auto' } }),
    btn('Add to watchlist', { type: 'submit', class: 'btn pri' }));
  el.append(h('div', { class: 'stack' },
    h('section', { class: 'card' }, h('div', { class: 'card-h' }, h('h2', {}, 'Watchlist'), h('span', { class: 'sub' }, 'logs ingested after you add an indicator are checked against it')),
      can('analyst') ? [f, err] : h('p', { class: 'mut' }, 'Analysts and admins can edit the watchlist.')),
    h('section', { class: 'card flat' }, items.length ? h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Indicator', 'Type', 'Note', 'Added', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, items.map(i => h('tr', {}, h('td', { class: 'mono' }, i.value), h('td', {}, h('span', { class: 'tag' }, i.kind)), h('td', { class: 'tx2' }, i.note), h('td', { class: 'mut' }, `${i.added_by}, ${ago(i.ts)}`),
        h('td', {}, can('analyst') ? btn('Remove', { class: 'btn sm ghost', onclick: async () => { try { await api('/iocs/' + i.id, { method: 'DELETE' }); toast(`Removed ${i.value}`); render(); } catch (x) { toast(x.message, true); } } }) : null)))))
      : h('div', { class: 'empty' }, h('b', {}, 'The watchlist is empty'), 'Add known-bad IPs or domains from threat reports. A match raises a critical alert.'))));
}

// ---------- audit ----------
async function pAudit(el) {
  const rows = await api('/audit');
  const seal = h('div', { class: 'seal' }, icon('audit', 22)), msg = h('div', {}, h('b', {}, 'Integrity not checked yet'), h('div', { class: 'mut' }, 'Every entry is hash-chained to the one before it and signed with this instance’s RSA key.'));
  const verify = btn('Verify integrity', { class: 'btn pri', onclick: async e => {
    const b = e.currentTarget; busy(b, true, 'Verifying…');
    try {
      const r = await api('/audit/verify');
      seal.className = 'seal ' + (r.ok === true ? 'ok' : r.ok === false ? 'bad' : ''); seal.replaceChildren(icon(r.ok === false ? 'x' : 'check', 22));
      msg.replaceChildren(r.ok === true ? h('b', { class: 'okm' }, `Verified ${plural(r.checked, 'entry')}. Chain and signatures are intact.`) : r.ok === null ? h('b', {}, r.note) : h('b', { class: 'err' }, `Tampering detected at entry #${r.broken_at}`),
        h('div', { class: 'mut' }, 'Checked just now.'));
    } catch (x) { msg.replaceChildren(errBox(x.message)); }
    busy(b, false); b.lastChild.textContent = b.dataset.l;
  } }, 'check');
  el.append(h('div', { class: 'stack' },
    h('section', { class: 'card' }, h('div', { class: 'verify' }, seal, msg, h('span', { class: 'spacer' }), verify,
      can('admin') ? h('a', { class: 'btn', href: '/api/audit/export', download: '' }, icon('download', 16), 'Export signed log') : null)),
    h('section', { class: 'card flat' }, h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['#', 'When', 'Who', 'What', 'Detail', 'Hash'].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.map(r => h('tr', {}, h('td', { class: 'mut' }, r.id), h('td', { class: 'mono' }, when(r.ts)), h('td', {}, r.actor === 'riskbyte-agent' ? h('span', { class: 'tag agent' }, 'Agent') : r.actor),
        h('td', {}, r.action.replace(/_/g, ' ')), h('td', { class: 'tx2' }, r.detail), h('td', { class: 'mono mut', title: r.hash }, r.hash.slice(0, 12))))))))));
}

// ---------- team ----------
async function pTeam(el) {
  const users = await api('/users');
  const invite = () => {
    const err = h('div'); let close;
    const f = h('form', { onsubmit: async e => {
      e.preventDefault(); err.replaceChildren(); const b = f.querySelector('button[type=submit]'); b.disabled = true;
      try {
        const r = await api('/users', { method: 'POST', body: { email: f.e.value, password: f.p.value, role: f.r.value } });
        close(); render(); let done;
        done = modal(`Enrollment for ${r.email}`, h('div', {}, h('p', { class: 'tx2', css: { marginBottom: '10px' } }, 'Share this privately with your teammate. It is shown only once.'), secretBlock(r),
          h('div', { class: 'row', css: { marginTop: '18px' } }, btn('Done', { class: 'btn pri', onclick: () => done() }))), { sticky: true });
      } catch (x) { err.append(errBox(x.message)); b.disabled = false; }
    } },
      h('label', { class: 'f' }, 'Email'), h('input', { name: 'e', type: 'email', required: true }),
      h('label', { class: 'f' }, 'Temporary password, at least 12 characters'), h('input', { name: 'p', type: 'password', required: true, minlength: 12, autocomplete: 'new-password' }),
      h('label', { class: 'f' }, 'Role'), h('select', { name: 'r' }, h('option', { value: 'analyst' }, 'Analyst: triage, propose and approve'), h('option', { value: 'viewer' }, 'Viewer: read only'), h('option', { value: 'admin' }, 'Admin: everything, including the team')),
      err, h('div', { class: 'row' }, btn('Cancel', { class: 'btn ghost', onclick: () => close() }), btn('Add teammate', { type: 'submit', class: 'btn pri' })));
    close = modal('Add a teammate', f);
  };
  el.append(h('section', { class: 'card flat' }, h('div', { class: 'filters' }, h('h2', {}, 'Team'), h('span', { class: 'spacer' }), btn('Add teammate', { class: 'btn pri', onclick: invite }, 'team')),
    h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['Email', 'Role', 'Recovery codes left', 'Status', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, users.map(u => {
        const self = u.email === me.email;
        const rs = h('select', { disabled: self, 'aria-label': 'Role for ' + u.email, css: { margin: 0, width: 'auto' }, onchange: async e => { try { await api(`/users/${u.id}/role`, { method: 'POST', body: { role: e.target.value } }); toast(`${u.email} is now ${e.target.value}`); } catch (x) { toast(x.message, true); render(); } } },
          ['admin', 'analyst', 'viewer'].map(r => h('option', { value: r }, r[0].toUpperCase() + r.slice(1))));
        rs.value = u.role;
        return h('tr', {}, h('td', {}, u.email, self ? h('span', { class: 'mut' }, ' (you)') : null), h('td', {}, rs), h('td', {}, u.recovery_left),
          h('td', {}, u.locked ? h('span', { class: 'err' }, 'Locked for 5 min') : h('span', { class: 'okm' }, 'Active')),
          h('td', {}, self ? null : btn('Remove', { class: 'btn sm danger', onclick: async () => { if (!(await confirmBox(`Remove ${u.email}?`, 'They will be signed out immediately and can no longer sign in.', 'Remove'))) return; try { await api('/users/' + u.id, { method: 'DELETE' }); toast(`Removed ${u.email}`); render(); } catch (x) { toast(x.message, true); } } })));
      })))));
}
function confirmBox(title, text, yes) {
  return new Promise(res => {
    let close, answered = false;
    const done = v => { answered = true; close(); res(v); };
    close = modal(title, h('div', {}, h('p', { class: 'tx2', css: { marginBottom: '16px' } }, text),
      h('div', { class: 'row' }, btn('Cancel', { class: 'btn ghost', onclick: () => done(false) }), btn(yes, { class: 'btn danger', onclick: () => done(true) }))));
    const obs = new MutationObserver(() => { if (!answered && !document.body.contains(document.querySelector('.modal'))) { obs.disconnect(); res(false); } });
    obs.observe(document.body, { childList: true });
  });
}

boot();
