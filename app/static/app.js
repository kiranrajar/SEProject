'use strict';
/* RiskByte console. Vanilla JS, no external resources, CSP-safe (no inline styles or handlers in markup). */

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
  overview: 'M3 12h4l3-8 4 16 3-8h4',
  billing: 'M3 6h18v12H3zM3 10h18M7 15h4',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 15a3 3 0 100-6 3 3 0 000 6z',
  eyeoff: 'M3 3l18 18M10.6 5.1A10 10 0 0112 5c6.5 0 10 7 10 7a17 17 0 01-3.2 4.1M6.6 6.6C3.9 8.3 2 12 2 12s3.5 7 10 7a9.7 9.7 0 005.4-1.6M9.9 9.9a3 3 0 004.2 4.2',
  alerts: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM12 8v5M12 16h.01',
  agent: 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 15l.8 2.2 2.2.8-2.2.8L19 21l-.8-2.2-2.2-.8 2.2-.8z',
  ingest: 'M12 16V4M7 9l5-5 5 5M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3',
  response: 'M13 2L4 14h7l-1 8 9-12h-7z',
  watchlist: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 16a4 4 0 100-8 4 4 0 000 8zM12 12h.01',
  audit: 'M9 12l2 2 4-4M7 4h10a2 2 0 012 2v12a2 2 0 01-2 2H7a2 2 0 01-2-2V6a2 2 0 012-2z',
  team: 'M16 20v-1a4 4 0 00-4-4H6a4 4 0 00-4 4v1M9 11a4 4 0 100-8 4 4 0 000 8zM22 20v-1a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8',
  logout: 'M15 3h4a2 2 0 012 2v14a2 2 0 01-2 2h-4M10 17l5-5-5-5M15 12H3',
  menu: 'M4 7h16M4 12h16M4 17h16', send: 'M5 12h14M13 6l6 6-6 6', copy: 'M9 9h10v10H9zM5 15V5h10',
  check: 'M5 12l5 5L20 7', x: 'M6 6l12 12M18 6L6 18', refresh: 'M20 11a8 8 0 10-2.3 5.7M20 4v7h-7',
  back: 'M15 18l-6-6 6-6', info: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 11v5M12 8h.01', warn: 'M12 3l10 18H2zM12 10v4M12 17h.01',
  globe: 'M12 21a9 9 0 100-18 9 9 0 000 18zM3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18',
  block_ip: 'M12 21a9 9 0 100-18 9 9 0 000 18zM5.6 5.6l12.8 12.8', isolate_host: 'M3 5h18v11H3zM8 20h8M12 16v4',
  disable_user: 'M15 20v-1a4 4 0 00-4-4H7a4 4 0 00-4 4v1M9 11a4 4 0 100-8 4 4 0 000 8zM17 8l4 4M21 8l-4 4',
  download: 'M12 4v12M7 11l5 5 5-5M4 20h16', key: 'M15 7a4 4 0 11-3.9 4.9L4 19v2h3v-2h2v-2h2l1.1-1.1A4 4 0 0115 7zM16.5 9.5h.01',
  plus: 'M12 5v14M5 12h14',
};
const icon = (n, size = 18) => s('svg', { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.7, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d: ICONS[n] || '' }));
const logo = (size = 24) => h('img', { src: 'logo.png', width: size, height: size, alt: '', class: 'logo', 'aria-hidden': 'true' });
// A password box with a show/hide button. The input keeps its name, so form code reads it as before.
function pwBox(inp) {
  const b = h('button', { type: 'button', class: 'eye', title: 'Show password', 'aria-label': 'Show password', 'aria-pressed': 'false' }, icon('eye', 17));
  b.onclick = () => { const show = inp.type === 'password'; inp.type = show ? 'text' : 'password';
    b.replaceChildren(icon(show ? 'eyeoff' : 'eye', 17)); const t = show ? 'Hide password' : 'Show password';
    b.title = t; b.setAttribute('aria-label', t); b.setAttribute('aria-pressed', String(show)); inp.focus(); };
  return h('div', { class: 'pw' }, inp, b);
}
const pwInput = attrs => pwBox(h('input', { ...attrs, type: 'password' }));

// ---------- state & API ----------
const root = document.getElementById('app');
let me = null, counts = { open: 0, pending: 0 }, chat = [], pendingQ = null, pollT = null;
const filt = { status: 'active', sev: '', q: '' };
const SEV = ['', 'Low', 'Medium', 'High', 'Critical'];
const ACT = { block_ip: 'Block IP', isolate_host: 'Isolate host', disable_user: 'Disable account' };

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
    if (r.status === 402 && me && me.sub && me.sub.active) { me.sub.active = false; location.hash = '#/billing'; render(); }
    const d = j && (j.detail || j.error); throw new Error(typeof d === 'string' ? d : `Request failed (${r.status})`);
  }
  return j;
}
// Permissions come from the server (perms.py). The interface only hides what the server would refuse anyway.
const can = p => !!(me && me.perms && me.perms.includes(p));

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
const day = (t, m = 'short') => new Date(t * 1000).toLocaleDateString(undefined, { day: 'numeric', month: m, year: 'numeric' });
const plural = (n, w) => `${n} ${n === 1 ? w : /[^aeiou]y$/.test(w) ? w.slice(0, -1) + 'ies' : w + 's'}`;
const nf = n => Number(n || 0).toLocaleString('en-US');

// ---------- shared components ----------
function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : ''), role: bad ? 'alert' : 'status' }, icon(bad ? 'warn' : 'check', 16), h('span', {}, msg));
  const box = $('#toasts'); box.append(t); while (box.children.length > 3) box.firstChild.remove(); setTimeout(() => t.remove(), bad ? 6500 : 4200);
}
const errBox = m => h('div', { class: 'err', role: 'alert' }, m);
const note = (kind, ic, ...kids) => h('div', { class: 'note-line ' + kind }, icon(ic, 16), h('div', {}, kids));
const pill = (cls, text) => h('span', { class: 'pill ' + cls }, text);
function busy(b, on, label) {
  if (!b) return; b.disabled = on; b.classList.toggle('busy', on);
  const t = b.querySelector('span:last-child') || b; t.textContent = on ? (label || t.textContent) : (b.dataset.l || t.textContent);
  const sp = b.querySelector('.spin'); if (on && !sp) b.prepend(h('span', { class: 'spin', 'aria-hidden': 'true' })); if (!on && sp) sp.remove();
}
function btn(label, attrs = {}, ic) { const b = h('button', { type: 'button', class: 'btn', ...attrs }, ic ? icon(ic, 15) : null, h('span', {}, label)); b.dataset.l = label; return b; }
const sec = (title, desc, right, ...body) => h('section', { class: 'sec' },
  h('header', { class: 'sec-h' }, h('div', {}, h('h2', {}, title), desc ? h('p', {}, desc) : null), right ? h('div', { class: 'sec-x' }, right) : null), body);
const empty = (title, text, ...act) => h('div', { class: 'empty' }, title ? h('b', {}, title) : null, text, act.length ? h('div', { class: 'row' }, act) : null);
const skeleton = () => h('div', { class: 'skel', 'aria-hidden': 'true' }, h('i', { class: 'h' }), h('i'), h('i'), h('i'), h('i'), h('i'));

function modal(title, body, opts = {}) {
  const prev = document.activeElement;
  const close = () => { scrim.remove(); document.removeEventListener('keydown', esc); if (prev && prev.focus) prev.focus(); };
  const esc = e => { if (e.key === 'Escape') close(); };
  const x = h('button', { type: 'button', class: 'iconbtn', 'aria-label': 'Close', onclick: () => close() }, icon('x', 16));
  const box = h('div', { class: 'modal' + (opts.wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    opts.raw ? body(x) : [h('div', { class: 'modal-h' }, h('h2', {}, title), x), h('div', { class: 'modal-b' }, body)]);
  const scrim = h('div', { class: 'scrim', onmousedown: e => { if (e.target === scrim && !opts.sticky) close(); } }, box);
  document.body.append(scrim); document.addEventListener('keydown', esc);
  setTimeout(() => { const f = box.querySelector('input:not([type=hidden]),select,textarea,.btn.pri'); if (f && !box.contains(document.activeElement)) f.focus(); }, 30);
  return close;
}
const foot = (...b) => h('div', { class: 'modal-f' }, b);

// ---------- boot / auth ----------
let authState = { first: false, signup: true };
async function boot() {
  clearInterval(pollT);
  try {
    const st = await api('/session');
    if (st.unconfigured) return configView(st.unconfigured);
    authState = { first: !!st.first, signup: st.signup !== false };
    if (!st.user) { me = null; return st.first ? signupView() : loginView(); }
    me = st.user; me.sub = st.subscription || { active: true };
    if (!location.hash || location.hash === '#/') location.hash = '#/overview'; else render();
    pollT = setInterval(refreshCounts, 30000);
  } catch { me = null; loginView(); }
}
function authShell(content) {
  const point = (ic, title, text) => h('li', {}, icon(ic, 18), h('div', {}, h('b', {}, title), h('span', {}, text)));
  root.replaceChildren(h('div', { class: 'auth' },
    h('aside', { class: 'auth-side' },
      h('div', { class: 'brand' }, logo(30), 'RiskByte'),
      h('div', { class: 'auth-pitch' },
        h('h1', {}, 'Find the attack in your logs before it finds you.'),
        h('p', {}, 'RiskByte reads your server, firewall and web logs, flags real attack patterns, explains each one with evidence and helps your team decide what to do.'),
        h('ul', { class: 'points' },
          point('alerts', 'Detects real attack patterns', 'Brute force, SQL injection, Log4Shell, port scans, encoded PowerShell and more.'),
          point('agent', 'Explains every alert', 'Risk score, MITRE ATT&CK technique, evidence and recommended steps.'),
          point('audit', 'Keeps a signed record', 'Every decision is written to a tamper-evident audit trail.'))),
      h('p', { class: 'auth-foot' }, 'Software Engineering project, Salim Habib University')),
    h('main', { class: 'auth-form' }, h('div', { class: 'box view' }, h('div', { class: 'brand mob' }, logo(28), 'RiskByte'), content),
      h('nav', { class: 'legal', 'aria-label': 'Policies' }, ...[['/pricing', 'Pricing'], ['/terms', 'Terms'], ['/privacy', 'Privacy'], ['/refunds', 'Refunds'], ['/contact', 'Contact']].map(([href, t]) => h('a', { href }, t))))));
}
function configView(msg) {
  authShell(h('div', {},
    h('h2', {}, 'Almost ready'),
    h('p', { class: 'lead' }, 'This deployment needs a database before anyone can sign up.'),
    h('ol', { class: 'config-steps' },
      h('li', {}, 'Open the project in Vercel and go to the Storage tab.'),
      h('li', {}, 'Create a Neon (Postgres) database and connect it to this project.'),
      h('li', {}, 'Redeploy, then come back here to create your account.')),
    h('p', { class: 'mut small', css: { marginTop: '20px' } }, msg)));
}
const switchLink = (text, label, fn) => h('p', { class: 'switch' }, text + ' ', h('a', { href: '#', onclick: e => { e.preventDefault(); fn(); } }, label));
function fieldErr(f, name, msg, err) { const i = f[name]; if (i) { i.setAttribute('aria-invalid', 'true'); i.addEventListener('input', () => i.removeAttribute('aria-invalid'), { once: true }); i.focus(); } err.append(errBox(msg)); }
function signupView() {
  const err = h('div');
  const meter = h('div', { class: 'meter', 'aria-hidden': 'true' }, h('i'), h('i'), h('i'));
  const hint = h('p', { class: 'hint' }, 'At least 12 characters. A short phrase is easiest to remember.');
  const f = h('form', { novalidate: true, onsubmit: async e => {
    e.preventDefault(); err.replaceChildren();
    if (!f.n.value.trim()) return fieldErr(f, 'n', 'Enter your name.', err);
    if (!/^\S+@\S+\.\S+$/.test(f.e.value.trim())) return fieldErr(f, 'e', 'Enter a valid email address, like name@company.com.', err);
    if (f.p.value.length < 12) return fieldErr(f, 'p', 'Use a password of at least 12 characters.', err);
    if (f.p.value !== f.p2.value) return fieldErr(f, 'p2', 'The two passwords do not match.', err);
    const b = f.querySelector('button[type=submit]'); busy(b, true, 'Creating account…');
    try {
      const r = await api('/signup', { method: 'POST', body: { name: f.n.value, email: f.e.value, password: f.p.value } });
      loginView({ email: r.email, notice: r.first ? 'Your administrator account is ready. Sign in to open your workspace.' : 'Your account is ready. Sign in to continue.' });
    } catch (x) { err.append(errBox(x.message)); busy(b, false); }
  } },
    h('h2', {}, authState.first ? 'Create your workspace' : 'Create your account'),
    h('p', { class: 'lead' }, authState.first ? 'You are the first person here, so this account becomes your organisation\'s administrator. Every workspace starts on the Free plan.' : 'Your account is private: you see only the logs you upload and the alerts found in them.'),
    h('label', { class: 'f', for: 'n' }, 'Full name'), h('input', { id: 'n', name: 'n', required: true, autocomplete: 'name', maxlength: 80 }),
    h('label', { class: 'f', for: 'e' }, 'Work email'), h('input', { id: 'e', name: 'e', type: 'email', required: true, autocomplete: 'email' }),
    h('label', { class: 'f', for: 'p' }, 'Password'), pwBox(h('input', { id: 'p', name: 'p', type: 'password', required: true, minlength: 12, autocomplete: 'new-password', 'aria-describedby': 'pwh',
      oninput: () => { const l = f.p.value.length, sc = l >= 20 ? 3 : l >= 16 ? 2 : l >= 12 ? 1 : 0; meter.className = 'meter m' + sc; hint.textContent = ['At least 12 characters. A short phrase is easiest to remember.', 'Good. Longer is even better.', 'Strong.', 'Very strong.'][sc]; } })),
    meter, Object.assign(hint, { id: 'pwh' }),
    h('label', { class: 'f', for: 'p2' }, 'Confirm password'), pwInput({ id: 'p2', name: 'p2', required: true, autocomplete: 'new-password' }),
    err, btn('Create account', { type: 'submit', class: 'btn pri' }),
    authState.first ? null : switchLink('Already have an account?', 'Sign in', () => loginView()));
  authShell(f); setTimeout(() => { if (!f.contains(document.activeElement)) f.n.focus(); }, 30);
}
function loginView(o = {}) {
  const err = h('div');
  const f = h('form', { onsubmit: async e => {
    e.preventDefault(); err.replaceChildren(); const b = f.querySelector('button[type=submit]'); busy(b, true, 'Signing in…');
    try { await api('/login', { method: 'POST', body: { email: f.e.value, password: f.p.value } }); await boot(); }
    catch (x) { err.append(errBox(x.message === 'Invalid email or password' ? 'That email or password is not right.' : x.message)); busy(b, false); }
  } },
    h('h2', {}, 'Sign in'), h('p', { class: 'lead' }, 'Welcome back. Sign in with your work email.'),
    o.notice ? h('div', { class: 'notice' }, note('ok', 'check', o.notice)) : null,
    h('label', { class: 'f', for: 'e' }, 'Email'), h('input', { id: 'e', name: 'e', type: 'email', required: true, autocomplete: 'username', value: o.email || null }),
    h('label', { class: 'f', for: 'p' }, 'Password'), pwInput({ id: 'p', name: 'p', required: true, autocomplete: 'current-password' }),
    err, btn('Sign in', { type: 'submit', class: 'btn pri' }),
    authState.signup ? switchLink('New to RiskByte?', 'Create an account', () => signupView()) : h('p', { class: 'switch' }, 'Need access? Ask an administrator to add you.'));
  authShell(f); setTimeout(() => { if (!f.contains(document.activeElement)) (o.email ? f.p : f.e).focus(); }, 30);
}
function changePassword() {
  const err = h('div'); let close;
  const f = h('form', { onsubmit: async e => {
    e.preventDefault(); err.replaceChildren();
    if (f.n.value.length < 12) return fieldErr(f, 'n', 'Use a new password of at least 12 characters.', err);
    if (f.n.value !== f.n2.value) return fieldErr(f, 'n2', 'The new passwords do not match.', err);
    const b = f.querySelector('button[type=submit]'); busy(b, true, 'Changing…');
    try { await api('/account/password', { method: 'POST', body: { current: f.c.value, new: f.n.value } }); close(); toast('Password changed. Other devices were signed out.'); }
    catch (x) { err.append(errBox(x.message)); busy(b, false); }
  } },
    h('label', { class: 'f' }, 'Current password'), pwInput({ name: 'c', required: true, autocomplete: 'current-password' }),
    h('label', { class: 'f' }, 'New password'), pwInput({ name: 'n', required: true, minlength: 12, autocomplete: 'new-password' }),
    h('p', { class: 'hint' }, 'At least 12 characters.'),
    h('label', { class: 'f' }, 'Confirm new password'), pwInput({ name: 'n2', required: true, autocomplete: 'new-password' }),
    err, foot(btn('Cancel', { class: 'btn ghost', onclick: () => close() }), btn('Change password', { type: 'submit', class: 'btn pri' })));
  close = modal('Change password', f);
}
const initials = n => (n || '?').split(/\s+/).map(w => w.replace(/[^\p{L}\p{N}]/gu, '')).filter(Boolean).slice(0, 2).map(w => w[0].toUpperCase()).join('') || '?';
const ROLE_LABEL = { developer: 'Developer', admin: 'Administrator', analyst: 'Analyst', member: 'Team member', viewer: 'Team member' };

// ---------- shell & routing ----------
// key: [label, icon, page fn, permission needed, description, nav group, layout]   layout: 'bare' = page draws its own heading
const PAGES = {
  overview: ['Overview', 'overview', pOverview, 'analytics.view', 'Threat level, attack chain and what needs attention', 'Monitor', 'bare'],
  alerts: ['Alerts', 'alerts', pAlerts, 'alerts.view', 'Investigate detections, evidence and recommended steps', 'Monitor', 'bare'],
  agent: ['Agent', 'agent', pAgent, 'agent.use', 'Ask questions about your data in plain language', 'Monitor', 'bare'],
  ingest: ['Upload logs', 'ingest', pIngest, 'files.view', 'Add log files for RiskByte to analyse. Preview first, then ingest.', 'Operate'],
  response: ['Response', 'response', pResponse, 'actions.view', 'Approve or reject proposed containment actions', 'Operate'],
  watchlist: ['Watchlist', 'watchlist', pWatchlist, 'watchlist.view', 'Known-bad IP addresses and domains. New logs are checked against them.', 'Operate'],
  audit: ['Audit trail', 'audit', pAudit, 'logs.view', 'Signed, tamper-evident record of every action', 'Govern'],
  team: ['Team', 'team', pTeam, 'teams.view', 'Who can use this workspace and what they can do', 'Govern'],
  billing: ['Subscription', 'billing', pBilling, 'billing.view', 'Your organisation\'s plan, usage, payments and licence', 'Govern'],
};
window.addEventListener('hashchange', () => { if (me) render(); });
document.addEventListener('keydown', e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement && document.activeElement.tagName);
  if (me && ((e.key === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !typing))) { const a = $('#ask'); if (a) { e.preventDefault(); a.focus(); } }
});
function render() {
  if (!me) return boot();
  const [page, arg] = (location.hash.replace(/^#\/?/, '') || 'overview').split('/');
  const locked = me.sub && !me.sub.active;      // no active subscription: only the Subscription page works
  const P = locked ? PAGES.billing : PAGES[page] && (!PAGES[page][3] || can(PAGES[page][3])) ? PAGES[page] : PAGES.overview;
  const key = Object.keys(PAGES).find(k => PAGES[k] === P);
  const visible = Object.entries(PAGES).filter(([k, v]) => (!v[3] || can(v[3])) && (!locked || k === 'billing'));
  const groups = [...new Set(visible.map(([, v]) => v[5]))];
  const side = h('nav', { class: 'side', 'aria-label': 'Main' },
    h('div', { class: 'brand' }, logo(26), 'RiskByte'),
    groups.map(g => h('div', { class: 'nav-g' }, h('span', {}, g), visible.filter(([, v]) => v[5] === g).map(([k, v]) =>
      h('a', { class: 'navi' + (k === key ? ' on' : ''), href: '#/' + k, 'aria-current': k === key ? 'page' : null }, icon(v[1], 17), v[0],
        k === 'alerts' ? h('span', { class: 'count', id: 'b-alerts', title: 'Open alerts' }, counts.open || '') : k === 'response' ? h('span', { class: 'count' + (counts.pending ? ' hot' : ''), id: 'b-resp', title: 'Waiting for approval' }, counts.pending || '') : null)))),
    h('div', { class: 'grow' }),
    h('div', { class: 'who' }, h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials(me.name)),
      h('div', { class: 'who-t' }, h('b', { title: me.email }, me.name || me.email), h('span', {}, me.role_label || ROLE_LABEL[me.role] || me.role)),
      h('button', { type: 'button', class: 'iconbtn', title: 'Change password', 'aria-label': 'Change password', onclick: changePassword }, icon('key', 16)),
      h('button', { type: 'button', class: 'iconbtn', title: 'Sign out', 'aria-label': 'Sign out', onclick: async () => { try { await api('/logout', { method: 'POST' }); } catch { /* already gone */ } me = null; chat = []; location.hash = ''; boot(); } }, icon('logout', 16))));
  const sideScrim = h('div', { class: 'side-scrim', onclick: () => side.classList.remove('open') });
  const ask = h('form', { class: 'ask', role: 'search', onsubmit: e => { e.preventDefault(); const v = ask.q.value.trim(); if (!v) return; pendingQ = v; ask.q.value = ''; if (key === 'agent') render(); else location.hash = '#/agent'; } },
    icon('agent', 15), h('input', { id: 'ask', name: 'q', placeholder: 'Ask the agent anything', autocomplete: 'off', 'aria-label': 'Ask the agent' }), h('kbd', {}, '/'));
  const actions = h('div', { class: 'ph-x' });
  const view = h('div', { class: 'view' });
  if (P[6] !== 'bare') view.append(h('header', { class: 'ph' }, h('div', {}, h('h1', {}, P[0]), P[4] ? h('p', {}, P[4]) : null), actions));
  const skel = skeleton(); view.append(skel);
  const _append = view.append.bind(view); view.append = (...n) => { skel.remove(); _append(...n.flat(Infinity).filter(x => x != null && x !== false)); };
  view.actions = actions;
  root.replaceChildren(h('div', { class: 'shell' }, side, sideScrim,
    h('div', { class: 'main' },
      h('header', { class: 'topbar' },
        h('button', { class: 'iconbtn menu-btn', type: 'button', 'aria-label': 'Open menu', onclick: () => side.classList.add('open') }, icon('menu', 18)),
        h('div', { class: 'crumb' }, h('span', { class: 'ws-name' }, 'RiskByte'), h('span', { class: 'sep' }, '/'), h('b', {}, P[0])),
        locked || key === 'agent' ? null : ask),
      subNote(), h('main', { class: 'page', id: 'main' }, view))));
  side.addEventListener('click', e => { if (e.target.closest('a')) side.classList.remove('open'); });
  Promise.resolve(P[2](view, arg)).catch(e => { skel.remove(); _append(note('bad', 'warn', e.message)); });
  if (!locked) refreshCounts();
  window.scrollTo(0, 0);
}
function subNote() {
  const u = me.sub;
  if (!u || !u.active || u.days_left == null || u.days_left > 7) return null;
  return h('div', { class: 'subnote' }, note('warn', 'billing', `${u.status === 'trial' ? 'Your free trial' : 'Your ' + u.plan_name + ' plan'} ends in ${plural(u.days_left, 'day')}. `,
    can('billing.purchase') ? h('a', { href: '#/billing' }, 'Renew now') : 'Ask your administrator to renew it.'));
}
async function refreshCounts() {
  if (!me || (me.sub && !me.sub.active)) return;
  try {
    const k = await api('/kpis'); counts = { open: k.open, pending: k.pending_actions };
    const a = $('#b-alerts'), r = $('#b-resp');
    if (a) a.textContent = counts.open || ''; if (r) { r.textContent = counts.pending || ''; r.className = 'count' + (counts.pending ? ' hot' : ''); }
  } catch { /* handled in api */ }
}

// ---------- charts ----------
const tip = () => $('#tip');
function showTip(e, text) { const t = tip(); t.textContent = text; t.style.display = 'block'; t.style.left = Math.min(e.clientX + 14, innerWidth - 220) + 'px'; t.style.top = (e.clientY + 14) + 'px'; }
const hideTip = () => { tip().style.display = 'none'; };
function timeline(data) {
  const W = 760, H = 200, pl = 34, pb = 26, pt = 6, n = data.length;
  if (!n) return empty(null, 'No timestamps to chart yet.');
  const max = Math.max(1, ...data.map(d => d.events)), bw = (W - pl) / n, y = v => pt + (H - pt - pb) * (1 - v / max);
  const g = s('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Events over time, with events tied to alerts highlighted' });
  [0, .5, 1].forEach(f => { const v = Math.round(max * f); g.append(s('line', { x1: pl, x2: W, y1: y(v), y2: y(v), class: 'grid', 'stroke-dasharray': f ? '2 4' : null }), s('text', { x: pl - 8, y: y(v) + 4, 'text-anchor': 'end', class: 'ax' }, nf(v))); });
  data.forEach((d, i) => {
    const x = pl + i * bw + Math.min(2, bw * .15), w = Math.max(2, bw - Math.min(4, bw * .3));
    const grp = s('g', { onmousemove: e => showTip(e, `${when(d.t)}\n${plural(d.events, 'event')}, ${d.flagged} tied to alerts`), onmouseleave: hideTip });
    grp.append(s('rect', { x: pl + i * bw, y: pt, width: bw, height: H - pt - pb, fill: 'transparent' }));
    if (d.events) grp.append(s('rect', { x, y: y(d.events), width: w, height: Math.max(1, H - pb - y(d.events)), rx: 1.5, fill: '#2A4763' }));
    if (d.flagged) grp.append(s('rect', { x, y: y(d.flagged), width: w, height: Math.max(2, H - pb - y(d.flagged)), rx: 1.5, fill: '#36C5D8' }));
    g.append(grp);
  });
  [0, Math.floor(n / 2), n - 1].forEach((i, k) => g.append(s('text', { x: pl + i * bw + (k === 2 ? bw : 0), y: H - 6, 'text-anchor': ['start', 'middle', 'end'][k], class: 'ax' },
    new Date(data[i].t * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }))));
  return h('div', { class: 'chart' }, g);
}
function scoreView(v) {
  return h('div', { class: 'score' }, h('div', { class: 'v' }, h('b', { class: riskClass(v) }, v), h('span', {}, '/ 100 risk')),
    h('div', { class: 'gauge ' + riskClass(v), role: 'img', 'aria-label': `Risk ${v} out of 100` }, h('i', { css: { width: v + '%' } })));
}
function chain(tactics) {
  const lit = tactics.filter(t => t.alerts).length;
  return h('div', {},
    h('div', { class: 'chain' }, tactics.map(t => h('div', { class: 'tac' + (t.alerts ? ' lit c' + t.severity : ''), title: t.techniques.length ? t.techniques.join(', ') : 'Nothing observed' },
      h('i'), h('span', { class: 'n' }, t.alerts || '0'), h('span', { class: 'nm' }, t.tactic)))),
    h('div', { class: 'chain-foot' }, h('span', {}, 'Earlier in an attack'), h('span', {}, `${lit} of 12 tactics observed`), h('span', {}, 'Later in an attack')));
}

// ---------- overview ----------
async function pOverview(el) {
  const o = await api('/overview'); const p = o.posture;
  const LV = { calm: 'Calm', guarded: 'Guarded', elevated: 'Elevated', high: 'High', severe: 'Severe' };
  if (o.events === 0) return el.append(welcome());
  const actions = h('div', { class: 'ph-x' });
  if (p.top.length) actions.append(h('a', { class: 'btn pri', href: '#/alerts/' + p.top[0] }, 'Open the riskiest alert'));
  if (o.pending_actions) actions.append(h('a', { class: 'btn', href: '#/response' }, `Review ${plural(o.pending_actions, 'pending action')}`));
  if (can('agent.triage')) actions.append(btn('Run triage again', { class: 'btn ghost', onclick: async e => { const b = e.currentTarget; busy(b, true, 'Triaging…'); try { const r = await api('/agent/triage', { method: 'POST' }); toast(`Triaged ${plural(r.triaged, 'alert')}. ${r.proposed ? plural(r.proposed, 'new action') + ' proposed.' : 'No new actions needed.'}`); render(); } catch (x) { toast(x.message, true); busy(b, false); } } }, 'refresh'));
  const posture = h('section', { class: 'posture lv-' + p.level },
    h('div', {}, h('div', { class: 'level' }, h('span', { class: 'dot' }), 'Threat level', h('b', {}, LV[p.level])),
      h('h1', {}, p.headline), p.points.length ? h('ul', { class: 'brief' }, p.points.map(t => h('li', {}, t))) : null),
    actions,
    h('dl', { class: 'metrics' }, [[nf(o.open), 'Open alerts'], [nf(o.events), 'Events analysed'], [nf(o.files), 'Files ingested'], [nf(o.pending_actions), 'Awaiting approval'], [ago(o.last_ingest), 'Last upload']]
      .map(([v, l]) => h('div', {}, h('dt', {}, l), h('dd', {}, v)))));
  const maxR = Math.max(1, ...o.sources.map(x => x.risk));
  const sources = sec('Top sources', 'Ranked by combined risk', null,
    o.sources.length ? h('ol', { class: 'rank' }, o.sources.map(x => h('li', {},
      h('div', { class: 'who-ip' }, h('a', { class: 'mono', href: '#/agent', onclick: () => { pendingQ = 'Tell me about ' + x.ip; } }, x.ip),
        h('span', { class: 'mut' }, `${plural(x.alerts, 'alert')}, ${x.internet ? 'internet' : 'internal'}`)),
      h('b', { class: riskClass(x.risk) }, x.risk),
      h('div', { class: 'bar' }, h('i', { class: 'b' + x.severity, css: { width: Math.round(100 * x.risk / maxR) + '%' } }))))) : empty(null, 'Sources appear here once alerts fire.'));
  const activity = sec('Activity', 'Events over the ingested time range', h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'e' }), 'All events'), h('span', {}, h('i', { class: 'fl' }), 'Tied to alerts')),
    timeline(o.timeline),
    o.feeds.length ? h('div', { class: 'feeds' }, 'Sources', o.feeds.map(f => h('span', { class: 'tag' }, `${f.source} ${nf(f.n)}`))) : null);
  const recent = sec('Riskiest open alerts', null, h('a', { href: '#/alerts' }, 'View all alerts'),
    o.recent.length ? h('div', { class: 'alist' }, o.recent.map(a => alertItem(a))) : empty('Nothing open', 'Every alert has been closed.'));
  el.append(posture,
    h('section', { class: 'sec' }, h('header', { class: 'sec-h' }, h('div', {}, h('h2', {}, 'Attack chain'), h('p', {}, 'MITRE ATT&CK tactics seen in open alerts, coloured by the worst severity'))), chain(o.tactics)),
    h('div', { class: 'cols' }, activity, sources), h('div', { class: 'sec' }, recent));
}
function welcome() {
  const first = (me.name || '').split(' ')[0];
  const step = (n, t, d) => h('li', {}, h('span', { class: 'num' }, 'Step ' + n), h('b', {}, t), h('span', {}, d));
  return h('div', { class: 'welcome' },
    h('h1', {}, first ? `Welcome, ${first}.` : 'Welcome.'),
    h('p', { class: 'lead' }, 'Your workspace is empty. Upload a log file and RiskByte will look for attacks in it, explain what it finds and suggest what to do.'),
    can('logs.upload') ? h('div', { class: 'acts' }, h('a', { class: 'btn pri lg', href: '#/ingest' }, icon('ingest', 16), 'Upload your first log file'),
      btn('Load a sample incident', { class: 'btn lg', title: 'A made-up attack on a small company, so you can see RiskByte at work. Does not count towards your plan limits.',
        onclick: async e => { const b = e.currentTarget; busy(b, true, 'Loading sample…'); try { const r = await api('/sample-incident', { method: 'POST' }); toast(`Sample incident loaded: ${plural(r.alerts, 'alert')} from ${plural(r.files, 'file')}.`); render(); } catch (x) { toast(x.message, true); busy(b, false); } } }, 'agent'),
      h('span', { class: 'mut small' }, 'No logs to hand? Explore a made-up attack first.'))
      : h('div', { css: { marginTop: '28px' } }, note('info', 'team', 'You see the alerts assigned to you. Nothing is assigned yet: an administrator assigns alerts from the Alerts page.')),
    h('ol', { class: 'howto' },
      step('1', 'Upload a log file', 'Server, firewall, IDS or web logs: syslog, JSON, CSV, Suricata, Zeek, Windows events, nginx or Apache.'),
      step('2', 'Review what was found', 'Each alert gets a risk score, an explanation with evidence and recommended steps.'),
      step('3', 'Decide and record', 'Approve or reject proposed actions. Every decision is signed into the audit trail.')));
}
function alertItem(a, sel, onclick) {
  return h(onclick ? 'button' : 'a', { class: 'arow' + (sel ? ' sel' : '') + (a.status === 'closed' ? ' closed' : ''), href: onclick ? null : '#/alerts/' + a.id, type: onclick ? 'button' : null, onclick, 'aria-current': sel ? 'true' : null },
    h('span', { class: 'rk ' + riskClass(a.risk), title: 'Risk score' }, a.risk),
    h('span', { css: { minWidth: 0 } }, h('div', { class: 'tt' }, a.title),
      h('div', { class: 'meta' }, h('span', {}, '#' + a.id), a.src_ip ? h('span', { class: 'mono' }, a.src_ip) : null, a.technique && a.technique.name ? h('span', {}, a.technique.name) : null,
        a.count > 1 ? h('span', {}, plural(a.count, 'event')) : null, a.assignee ? h('span', {}, 'Assigned to ' + a.assignee.split('@')[0]) : null,
        me && can('data.view_all') && a.owner && a.owner !== me.email ? h('span', { class: 'owner', title: 'Uploaded by ' + a.owner }, a.owner.split('@')[0]) : null)),
    h('span', { class: 'end' }, a.status !== 'open' ? h('span', { class: 'st ' + a.status }, a.status[0].toUpperCase() + a.status.slice(1)) : null, sevChip(a.severity)));
}

// ---------- alerts ----------
async function pAlerts(el, arg) {
  const sel = arg ? Number(arg) : null;
  const all = await api('/alerts');
  const list = h('div', { class: 'alist' }), det = h('section', { class: 'dpane', id: 'detail', 'aria-label': 'Alert detail' });
  const grid = h('div', { class: 'split' + (sel ? ' has-sel' : '') });
  const cnt = h('span', { class: 'mut small' });
  const draw = () => {
    const ql = filt.q.toLowerCase();
    const rows = all.filter(a => (filt.status === 'all' || (filt.status === 'active' ? a.status !== 'closed' : a.status === filt.status)) && (!filt.sev || String(a.severity) === filt.sev) &&
      (!ql || [a.title, a.src_ip, a.mitre, a.rule, a.target_user, a.target_host, '#' + a.id, a.technique && a.technique.name].join(' ').toLowerCase().includes(ql)));
    list.replaceChildren(...(rows.length ? rows.map(a => alertItem(a, a.id === sel)) : [all.length ? empty(null, 'No alerts match these filters.') : empty('No alerts yet', 'Upload logs and the agent will triage them here.', h('a', { class: 'btn', href: '#/ingest' }, 'Upload logs'))]));
    cnt.textContent = `${rows.length} of ${all.length}`;
  };
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Status filter' }, [['active', 'Active'], ['investigating', 'Investigating'], ['closed', 'Closed'], ['all', 'All']].map(([k, l]) =>
    h('button', { type: 'button', class: filt.status === k ? 'on' : '', 'aria-pressed': String(filt.status === k), onclick: e => { filt.status = k; seg.querySelectorAll('button').forEach(b => { b.className = ''; b.setAttribute('aria-pressed', 'false'); }); e.currentTarget.className = 'on'; e.currentTarget.setAttribute('aria-pressed', 'true'); draw(); } }, l)));
  const sevSel = h('select', { class: 'sm', 'aria-label': 'Severity', onchange: e => { filt.sev = e.target.value; draw(); } },
    h('option', { value: '' }, 'Any severity'), [4, 3, 2, 1].map(n => h('option', { value: String(n) }, SEV[n])));
  sevSel.value = filt.sev;
  const search = h('input', { type: 'search', placeholder: 'Filter by title, IP, user or technique', value: filt.q, 'aria-label': 'Filter alerts', oninput: e => { filt.q = e.target.value; draw(); } });
  grid.append(h('div', { class: 'lpane' }, h('div', { class: 'filters' }, h('div', { class: 'row' }, h('h1', { css: { fontSize: '18px' } }, 'Alerts'), h('span', { class: 'spacer' }), cnt), search, h('div', { class: 'frow' }, seg, sevSel)), list), det);
  el.append(grid); draw();
  if (sel) await detail(det, sel); else det.append(h('div', { class: 'empty-det' }, icon('alerts', 30), h('b', {}, 'Select an alert'), h('span', {}, 'The agent’s verdict, evidence and response options appear here.')));
}

async function detail(box, id) {
  box.replaceChildren(skeleton());
  let d; try { d = await api('/alerts/' + id); } catch (x) { box.replaceChildren(note('bad', 'warn', x.message)); return; }
  const a = d.alert, edit = can('alerts.manage');
  let team = null; if (can('alerts.assign_any') && can('teams.view')) { try { team = await api('/users'); } catch { /* picker stays hidden */ } }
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
    return h('button', { type: 'button', class: 'ropt', disabled: !edit || !tgt || a.status === 'closed', title: tgt ? `${l}: ${tgt}` : 'No target in the evidence',
      onclick: async e => { const b = e.currentTarget; b.disabled = true; try { await api(`/alerts/${id}/propose`, { method: 'POST', body: { type: t } }); toast(`Proposed: ${l.toLowerCase()} ${tgt}. Approve it in Response.`); reload(); } catch (x) { respOut.replaceChildren(errBox(x.message)); b.disabled = false; } } },
      h('span', { class: 'row' }, icon(t, 16), l), h('span', { class: 't' }, tgt || 'No target in the evidence'));
  }));
  const aiOut = h('div');
  const noteIn = h('textarea', { placeholder: 'What did you check? What did you find?', 'aria-label': 'New note', maxlength: 4000 });
  const dsec = (title, ...kids) => h('div', { class: 'dsec' }, title ? h('h3', {}, title) : null, kids);
  box.replaceChildren(
    h('a', { class: 'btn ghost sm back', href: '#/alerts' }, icon('back', 15), 'All alerts'),
    h('div', { class: 'det-h' }, sevChip(a.severity), h('span', {}, `#${a.id}`), h('span', {}, a.rule.replace(/_/g, ' ')), h('span', { class: 'spacer' }), statusSeg),
    h('h2', { class: 'det-title' }, a.title),
    h('div', { class: 'det-meta' },
      a.src_ip ? h('span', {}, 'Source ', h('b', { class: 'mono' }, a.src_ip)) : null,
      a.technique ? h('span', {}, h('b', {}, a.technique.id), `${a.technique.name ? ' ' + a.technique.name : ''}${a.technique.tactic ? ', ' + a.technique.tactic : ''}`) : null,
      h('span', {}, `First seen ${ago(a.first_seen)}, last ${ago(a.last_seen)}`),
      can('data.view_all') && a.owner && a.owner !== me.email ? h('span', {}, `Belongs to ${a.owner}`) : null,
      h('span', {}, a.assignee ? ['Assigned to ', h('b', {}, a.assignee)] : 'Unassigned'),
      edit && !can('alerts.assign_any') ? h('button', { type: 'button', class: 'btn ghost sm', onclick: async () => { try { await api(`/alerts/${id}/assign`, { method: 'POST', body: { assignee: a.assignee === me.email ? '' : me.email } }); reload(); } catch (x) { toast(x.message, true); } } }, a.assignee === me.email ? 'Unassign me' : 'Assign to me') : null,
      edit && can('alerts.assign_any') && team ? h('label', { class: 'row', css: { gap: '6px' } }, h('span', { class: 'sr' }, 'Assign to'), h('select', { class: 'sm', 'aria-label': 'Assign to', onchange: async e => {
        try { await api(`/alerts/${id}/assign`, { method: 'POST', body: { assignee: e.target.value } }); toast(e.target.value ? `Assigned #${id} to ${e.target.value}` : `Unassigned #${id}`); reload(); } catch (x) { toast(x.message, true); } } },
        h('option', { value: '' }, 'Assign to…'), team.filter(u => !u.developer).map(u => h('option', { value: u.email, selected: u.email === a.assignee || null }, `${u.name || u.email} (${u.role_label})`)))) : null),
    dsec(null, h('div', { class: 'verdict' }, scoreView(d.risk),
      h('div', {}, h('h3', {}, 'Agent verdict: ', h('span', { class: riskClass(d.risk) }, d.verdict.label)), h('ul', { class: 'reasons' }, d.verdict.reasons.map(r => h('li', {}, r)))))),
    dsec('What happened', narr,
      edit ? h('div', { class: 'row', css: { marginTop: '14px' } }, btn('Ask the local model for a second opinion', { class: 'btn sm', onclick: async e => {
        const b = e.currentTarget; busy(b, true, 'Asking the local model…');
        try { const r = await api(`/alerts/${id}/ai`, { method: 'POST' }); aiOut.replaceChildren(h('div', { class: 'ai-out' }, r.available ? [h('b', {}, 'Local model (check it against the evidence): '), r.summary] : r.hint)); }
        catch (x) { aiOut.replaceChildren(errBox(x.message)); } busy(b, false); } }, 'agent')) : null, aiOut),
    d.playbook.length ? dsec('Recommended steps', h('ol', { class: 'steps' }, d.playbook.map(t => h('li', {}, t)))) : null,
    dsec('Respond',
      h('p', { class: 'mut small', css: { marginBottom: '14px' } }, 'Proposals go to the Response queue. Approving one asks for your password again.'), resp, respOut,
      d.actions.length ? h('div', { class: 'alog' }, d.actions.map(x => h('div', {},
        icon(x.type, 15), h('span', {}, `${ACT[x.type] || x.type} `, h('span', { class: 'mono' }, x.target)), h('span', { class: 'state-' + x.state }, x.state === 'approved_not_executed' ? 'approved (recorded)' : x.state.replace(/_/g, ' ')),
        x.proposed_by === 'riskbyte-agent' ? h('span', { class: 'tag agent' }, 'Proposed by agent') : h('span', { class: 'mut' }, 'by ' + x.proposed_by)))) : null),
    d.related.length ? dsec('Same source, other alerts', h('div', { class: 'alist' }, d.related.map(r => alertItem({ ...r, src_ip: '', count: 1 })))) : null,
    dsec(null, h('div', { class: 'sec-h' }, h('div', {}, h('h3', {}, 'Evidence'), h('p', {}, plural(d.events.length, 'event') + (d.events.length === 100 ? ', first 100 shown' : '')))),
      h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['ID', 'Time', 'Source', 'From', 'To', 'Message'].map(t => h('th', {}, t)))),
        h('tbody', {}, d.events.map(e => h('tr', { id: 'ev-' + e.id }, h('td', { class: 'mono' }, 'E' + e.id), h('td', { class: 'mono' }, e.ts), h('td', {}, e.source), h('td', { class: 'mono' }, e.src_ip),
          h('td', { class: 'mono' }, e.dst_ip + (e.dport ? ':' + e.dport : '')), h('td', { class: 'mono msg' }, e.msg))))))),
    dsec('Notes',
      d.notes.length ? h('div', { class: 'notes' }, d.notes.map(n => h('div', { class: 'note' }, h('div', { class: 'by' }, `${n.author}, ${when(n.ts)}`), h('div', {}, n.body)))) : h('p', { class: 'mut', css: { marginBottom: '14px' } }, 'No notes yet.'),
      edit ? h('div', {}, noteIn, btn('Add note', { class: 'btn', onclick: async () => { if (!noteIn.value.trim()) return noteIn.focus(); try { await api(`/alerts/${id}/notes`, { method: 'POST', body: { body: noteIn.value } }); toast('Note added'); reload(); } catch (x) { toast(x.message, true); } } })) : null));
}

// ---------- agent ----------
const SUGGEST = ['What should I do first?', 'Give me a summary', 'Top attackers', 'Show critical alerts', 'Which MITRE techniques are we seeing?', 'Any actions waiting for approval?', 'What can you detect?'];
async function pAgent(el) {
  const inner = h('div', { class: 'log-in' });
  const log = h('div', { class: 'log', 'aria-live': 'polite' }, inner);
  const inp = h('input', { name: 'q', placeholder: 'Ask about an alert (#12), an IP, a user or a technique (T1110)', autocomplete: 'off', 'aria-label': 'Message the agent' });
  const clear = btn('Clear', { class: 'btn ghost sm', onclick: () => { chat = []; draw(); inp.focus(); } });
  const draw = () => {
    inner.replaceChildren(...(chat.length ? chat.map(msgView) : [h('div', { class: 'chat-empty' }, logo(36),
      h('h2', {}, 'Ask the RiskByte agent'), h('p', {}, 'It reads your alerts, events and response queue and answers from that data, citing alert numbers. Free-form questions go to the optional local model when it is running.'),
      h('div', { class: 'chips' }, SUGGEST.map(t => h('button', { type: 'button', class: 'chip', onclick: () => send(t) }, t))))]));
    clear.style.display = chat.length ? '' : 'none';
    log.scrollTop = log.scrollHeight;
  };
  const send = async q => {
    q = (q || '').trim(); if (!q) return;
    chat.push({ me: q }, { wait: true }); draw();
    try { chat[chat.length - 1] = await api('/agent/ask', { method: 'POST', body: { question: q } }); }
    catch (x) { chat[chat.length - 1] = { answer: x.message, engine: 'error' }; }
    draw();
  };
  const form = h('form', { class: 'composer', onsubmit: e => { e.preventDefault(); const v = inp.value; inp.value = ''; send(v); } }, inp, clear,
    h('button', { class: 'btn pri', type: 'submit', 'aria-label': 'Send' }, icon('send', 15)));
  el.append(h('div', { class: 'chat' }, log, h('div', { class: 'composer-w' }, form, h('p', { class: 'small' }, 'Answers come from your own data. Check them against the evidence before acting.'))));
  draw();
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
    bd.append(h('span', { class: 'engine' }, 'Answered by: ' + (ENG[m.engine] || m.engine)));
  }
  return h('div', { class: 'msg bot' }, h('div', { class: 'av' }, logo(22)), bd);
}

// ---------- ingest ----------
async function pIngest(el) {
  const files = await api('/files');
  const res = h('div'); let chosen = null;
  const fileIn = h('input', { type: 'file', accept: '.log,.txt,.json,.ndjson,.jsonl,.csv,.gz,.zip,.eve', onchange: () => pick(fileIn.files[0]) });
  const label = h('span', { class: 'mut' }, 'JSON, NDJSON, CSV, syslog, Suricata EVE, Zeek, Windows event JSON, nginx or Apache access logs, .gz and .zip. Up to 25 MB.');
  const title = h('b', {}, 'Drop a log file here or choose one');
  const drop = h('label', { class: 'drop', tabindex: 0, onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileIn.click(); } } },
    icon('ingest', 26), title, label, fileIn);
  ['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => { if (e.dataTransfer.files[0]) pick(e.dataTransfer.files[0]); });
  const pick = f => { if (!f) return; chosen = f; title.textContent = f.name; label.textContent = `${(f.size / 1024).toFixed(1)} KB. Choose another file to replace it.`; go(true); };
  const go = async dry => {
    if (!chosen) return res.replaceChildren(errBox('Choose a file first.'));
    const fd = new FormData(); fd.append('file', chosen);
    res.replaceChildren(h('div', { class: 'result row' }, h('span', { class: 'typing' }, h('i'), h('i'), h('i')), h('span', { class: 'mut' }, dry ? 'Reading the file…' : 'Ingesting and triaging…')));
    try {
      const r = await api('/upload?dry=' + (dry ? 1 : 0), { method: 'POST', body: fd });
      const kv = h('div', { class: 'kv' }, [[r.format || 'unknown', 'Format'], [nf(r.parsed), 'Events parsed'], [nf(r.failed), 'Lines not understood']].concat(dry ? [] : [[r.alerts_created, 'New alerts'], [r.actions_proposed, 'Actions proposed']]).map(([v, l]) => h('div', {}, h('b', {}, v), h('span', {}, l))));
      const box = h('div', { class: 'result' }, h('div', { class: 'row', css: { marginBottom: '16px' } }, h('h3', {}, dry ? 'Preview' : 'Ingested'), dry ? pill('p-info', 'Not saved yet') : pill('p-ok', 'Saved and triaged'), r.failed ? pill('p-warn', 'Some lines unreadable') : null), kv);
      if (r.failures.length) box.append(h('details', { css: { marginTop: '14px' } }, h('summary', {}, `Show the first ${r.failures.length} lines that could not be read`),
        h('ul', { class: 'mono' }, r.failures.map(x => h('li', {}, `${x.line}: ${x.reason}`)))));
      if (dry) {
        box.append(r.preview.length ? h('div', { class: 'scroll', css: { marginTop: '18px' } }, h('table', { class: 'tbl prev' }, h('thead', {}, h('tr', {}, ['Time', 'Source', 'From', 'User', 'Message'].map(t => h('th', {}, t)))),
          h('tbody', {}, r.preview.map(e => h('tr', {}, h('td', { class: 'mono' }, e.ts), h('td', {}, e.source), h('td', { class: 'mono' }, e.src_ip), h('td', {}, e.usr), h('td', { class: 'mono msg' }, e.msg)))))) : null,
          h('div', { class: 'row', css: { marginTop: '18px' } }, r.parsed ? btn(`Ingest ${plural(r.parsed, 'event')}`, { class: 'btn pri', onclick: e => { busy(e.currentTarget, true, 'Ingesting…'); go(false); } }, 'ingest') : errBox('Nothing in this file could be read, so there is nothing to ingest.')));
      } else {
        box.append(h('div', { class: 'row', css: { marginTop: '18px' } }, h('span', { class: 'mut mono' }, 'SHA-256 ' + r.sha256.slice(0, 24) + '…'), h('span', { class: 'spacer' }),
          r.alerts_touched ? h('a', { class: 'btn pri', href: '#/alerts' }, 'Review alerts') : h('span', { class: 'okm' }, 'No detection rule matched this file.')));
        chosen = null; fileIn.value = ''; title.textContent = 'Drop another log file here or choose one'; refreshCounts(); hist.replaceChildren(histTable(await api('/files')));
      }
      res.replaceChildren(box);
    } catch (x) { res.replaceChildren(h('div', { class: 'result' }, note('bad', 'warn', x.message))); }
  };
  const histTable = fs => fs.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, [['File'], ['Format'], ['Parsed', 'num'], ['Unreadable', 'num'], ['By'], ['When']].map(([t, c]) => h('th', { class: c }, t)))),
    h('tbody', {}, fs.map(f => h('tr', {}, h('td', {}, f.name), h('td', { class: 'tx2' }, f.fmt), h('td', { class: 'num' }, nf(f.parsed)), h('td', { class: 'num' + (f.failed ? '' : ' mut') }, nf(f.failed)), h('td', { class: 'mut' }, f.uploader), h('td', { class: 'mut' }, ago(f.ts))))))) : empty('No files yet', 'Files you ingest are listed here with their parse results.');
  const hist = h('div', {}, histTable(files));
  el.append(h('div', { class: 'cols top' },
    h('section', { class: 'sec' }, can('logs.upload') ? [drop, res] : note('info', 'info', 'Your role can see ingested files but cannot upload them.')),
    h('section', { class: 'sec' }, h('header', { class: 'sec-h' }, h('div', {}, h('h2', {}, 'What happens next'))),
      h('ol', { class: 'steps' }, h('li', {}, 'Lines are parsed and anything unreadable is reported, never silently dropped.'), h('li', {}, 'Detection rules run locally and repeated matches merge into one alert.'),
        h('li', {}, 'The agent scores each alert, explains it with evidence and proposes a first response for the riskiest.'), h('li', {}, 'The original file is kept and its SHA-256 goes into the signed audit trail.')))),
    h('div', { class: 'sec', css: { marginTop: '40px' } }, h('header', { class: 'sec-h' }, h('div', {}, h('h2', {}, 'Ingested files'), h('p', {}, plural(files.length, 'file')))), hist));
}

// ---------- response ----------
async function pResponse(el, arg) {
  const all = await api('/actions'); const view = arg === 'history' ? 'history' : 'waiting';
  const rows = all.filter(a => view === 'waiting' ? a.state === 'proposed' : a.state !== 'proposed');
  const approve = a => {
    const err = h('div'), code = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Your password', 'aria-label': 'Your password' });
    let close;
    const f = h('form', { onsubmit: async e => {
      e.preventDefault(); err.replaceChildren(); const b = f.querySelector('button[type=submit]'); busy(b, true, 'Approving…');
      try { await api(`/actions/${a.id}/approve`, { method: 'POST', body: { password: code.value }, quiet401: true }); close(); toast(`Approved: ${ACT[a.type].toLowerCase()} ${a.target}. Recorded in the audit trail; nothing was executed.`); render(); }
      catch (x) { err.append(errBox(x.message === 'Password confirmation failed' ? 'That password is not right. Try again.' : x.message)); busy(b, false); code.setAttribute('aria-invalid', 'true'); code.select(); }
    } },
      h('p', { class: 'lead' }, `${ACT[a.type]} `, h('span', { class: 'mono' }, a.target), ` for alert #${a.alert_id}. Re-enter your password to confirm this decision.`),
      h('label', { class: 'f' }, 'Password'), pwBox(code), err, foot(btn('Cancel', { class: 'btn ghost', onclick: () => close() }), btn('Approve', { type: 'submit', class: 'btn pri' }, 'check')));
    close = modal('Approve response', f);
  };
  const OUT = { approved_not_executed: ['Approved, recorded', 'p-ok'], rejected: ['Rejected', 'p-mut'], cancelled: ['Cancelled', 'p-mut'] };
  const list = rows.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl' },
    h('thead', {}, h('tr', {}, ['Action', 'Target', 'Alert', 'Proposed by', view === 'waiting' ? '' : 'Outcome'].map(t => h('th', {}, t)))),
    h('tbody', {}, rows.map(a => h('tr', {},
      h('td', {}, h('span', { class: 'row', css: { gap: '8px', flexWrap: 'nowrap' } }, icon(a.type, 16), ACT[a.type] || a.type)),
      h('td', { class: 'mono' }, a.target),
      h('td', {}, h('a', { href: '#/alerts/' + a.alert_id }, `#${a.alert_id} ${a.alert_title || ''}`), a.reason ? h('div', { class: 'cell-sub' }, a.reason) : null),
      h('td', {}, a.proposed_by === 'riskbyte-agent' ? h('span', { class: 'tag agent' }, icon('agent', 12), 'Agent') : h('span', { class: 'tx2' }, a.proposed_by), h('div', { class: 'cell-sub' }, ago(a.ts))),
      h('td', { class: view === 'waiting' ? 'act' : '' }, view === 'waiting' ? (can('actions.decide') ? h('div', { class: 'row', css: { justifyContent: 'flex-end', flexWrap: 'nowrap', gap: '6px' } },
        btn('Preview', { class: 'btn sm ghost', onclick: async () => { try { toast((await api(`/actions/${a.id}/preview`)).preview); } catch (x) { toast(x.message, true); } } }),
        btn('Reject', { class: 'btn sm', onclick: async () => { try { await api(`/actions/${a.id}/reject`, { method: 'POST' }); toast('Rejected'); render(); } catch (x) { toast(x.message, true); } } }),
        btn('Approve', { class: 'btn sm pri', onclick: () => approve(a) })) : h('span', { class: 'mut' }, 'Analysts approve'))
        : h('div', {}, pill((OUT[a.state] || ['', 'p-mut'])[1], (OUT[a.state] || [a.state])[0]), a.approved_by ? h('div', { class: 'cell-sub' }, a.approved_by) : null))))))) :
    empty(view === 'waiting' ? 'Nothing waiting for approval' : 'No decisions yet', view === 'waiting' ? 'The agent proposes responses for the riskiest alerts. You can also propose one from any alert.' : 'Approved and rejected actions will be listed here.');
  const waiting = all.filter(a => a.state === 'proposed').length;
  el.append(note('info', 'info', 'No firewall, EDR or directory integration is connected yet, so approving records a signed decision but does not change anything on your network. Carry out the action in your own tools after approving.'),
    h('nav', { class: 'tabs', 'aria-label': 'Response views' }, h('a', { class: view === 'waiting' ? 'on' : '', href: '#/response' }, 'Waiting', h('span', { class: 'n' }, waiting)),
      h('a', { class: view === 'history' ? 'on' : '', href: '#/response/history' }, 'History', h('span', { class: 'n' }, all.length - waiting))),
    h('div', { css: { paddingTop: '16px' } }, list));
}

// ---------- watchlist ----------
async function pWatchlist(el) {
  const items = await api('/iocs'); const err = h('div');
  const f = h('form', { class: 'row', css: { alignItems: 'flex-end', gap: '10px' }, onsubmit: async e => {
    e.preventDefault(); err.replaceChildren();
    if (!f.v.value.trim()) return fieldErr(f, 'v', 'Enter an IP address or a domain.', err);
    const b = f.querySelector('button[type=submit]'); busy(b, true, 'Adding…');
    try { await api('/iocs', { method: 'POST', body: { value: f.v.value, note: f.n.value } }); toast(`Added ${f.v.value.trim()} to the watchlist`); render(); } catch (x) { err.append(errBox(x.message)); busy(b, false); }
  } },
    h('div', { css: { flex: '1 1 220px' } }, h('label', { class: 'f', for: 'ioc-v' }, 'IP address or domain'), h('input', { id: 'ioc-v', name: 'v', placeholder: '203.0.113.7 or bad.example', autocomplete: 'off' })),
    h('div', { css: { flex: '2 1 280px' } }, h('label', { class: 'f', for: 'ioc-n' }, 'Why it matters (optional)'), h('input', { id: 'ioc-n', name: 'n', placeholder: 'Source of the report, campaign name…' })),
    h('div', { css: { marginBottom: '16px' } }, btn('Add to watchlist', { type: 'submit', class: 'btn pri' }, 'plus')));
  el.append(
    can('watchlist.manage') ? h('section', { class: 'sec flush' }, f, err, h('p', { class: 'mut small', css: { marginTop: '-4px' } }, 'A match in logs ingested after you add an indicator raises a critical alert.')) : note('info', 'info', 'Analysts and administrators can edit the watchlist.'),
    h('section', { class: 'sec' }, h('header', { class: 'sec-h' }, h('div', {}, h('h2', {}, 'Indicators'), h('p', {}, plural(items.length, 'indicator')))),
      items.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl mid' }, h('thead', {}, h('tr', {}, ['Indicator', 'Type', 'Note', 'Added', ''].map(t => h('th', {}, t)))),
        h('tbody', {}, items.map(i => h('tr', {}, h('td', { class: 'mono' }, i.value), h('td', {}, h('span', { class: 'tag' }, i.kind)), h('td', { class: 'tx2' }, i.note || h('span', { class: 'dim' }, 'No note')), h('td', { class: 'mut' }, `${i.added_by}, ${ago(i.ts)}`),
          h('td', { class: 'act' }, can('watchlist.manage') ? btn('Remove', { class: 'btn sm ghost', onclick: async () => { try { await api('/iocs/' + i.id, { method: 'DELETE' }); toast(`Removed ${i.value}`); render(); } catch (x) { toast(x.message, true); } } }) : null))))))
        : empty('The watchlist is empty', 'Add known-bad IPs or domains from threat reports. A match raises a critical alert.')));
}

// ---------- audit ----------
async function pAudit(el) {
  const rows = await api('/audit');
  const seal = h('div', { class: 'seal' }, icon('audit', 20)), msg = h('div', { class: 'txt' }, h('b', {}, 'Integrity not checked yet'), h('div', { class: 'mut small' }, 'Every entry is hash-chained to the one before it and signed with this instance’s RSA key.'));
  const verify = btn('Verify integrity', { class: 'btn pri', onclick: async e => {
    const b = e.currentTarget; busy(b, true, 'Verifying…');
    try {
      const r = await api('/audit/verify');
      seal.className = 'seal ' + (r.ok === true ? 'ok' : r.ok === false ? 'bad' : ''); seal.replaceChildren(icon(r.ok === false ? 'x' : 'check', 20));
      msg.replaceChildren(r.ok === true ? h('b', { class: 'okm' }, `Verified ${plural(r.checked, 'entry')}. Chain and signatures are intact.`) : r.ok === null ? h('b', {}, r.note) : h('b', { css: { color: 'var(--bad)' } }, `Tampering detected at entry #${r.broken_at}`),
        h('div', { class: 'mut small' }, 'Checked just now.'));
    } catch (x) { msg.replaceChildren(errBox(x.message)); }
    busy(b, false);
  } }, 'check');
  if (!can('logs.view_system')) el.append(note('info', 'info', can('logs.view_team') ? 'You see your team\'s activity. Payment, licence, failed sign-in and system entries are kept for the RiskByte developer.' : 'You see your own activity. Payment, licence and system entries are kept for the RiskByte developer.'));
  el.append(h('div', { class: 'integrity' }, seal, msg, verify,
      can('logs.export') ? h('a', { class: 'btn', href: '/api/audit/export', download: '' }, icon('download', 15), 'Export signed log') : null),
    rows.length ? h('div', { class: 'scroll' }, h('table', { class: 'tbl' }, h('thead', {}, h('tr', {}, ['#', 'When', 'Who', 'What', 'Detail', 'Hash'].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.map(r => h('tr', {}, h('td', { class: 'mut' }, r.id), h('td', { class: 'mono' }, when(r.ts)), h('td', {}, r.actor === 'riskbyte-agent' ? h('span', { class: 'tag agent' }, 'Agent') : r.actor),
        h('td', {}, r.action.replace(/_/g, ' ')), h('td', { class: 'tx2' }, r.detail), h('td', { class: 'mono mut', title: r.hash }, r.hash.slice(0, 12))))))) : empty('No entries yet', 'Sign-ins, uploads and decisions are recorded here.'));
}

// ---------- team ----------
async function pTeam(el) {
  const users = await api('/users');
  const invite = () => {
    const err = h('div'); let close;
    const f = h('form', { novalidate: true, onsubmit: async e => {
      e.preventDefault(); err.replaceChildren();
      if (!f.nm.value.trim()) return fieldErr(f, 'nm', 'Enter their name.', err);
      if (!/^\S+@\S+\.\S+$/.test(f.e.value.trim())) return fieldErr(f, 'e', 'Enter a valid email address.', err);
      if (f.p.value.length < 12) return fieldErr(f, 'p', 'Use a temporary password of at least 12 characters.', err);
      const b = f.querySelector('button[type=submit]'); busy(b, true, 'Adding…');
      try {
        const r = await api('/users', { method: 'POST', body: { name: f.nm.value, email: f.e.value, password: f.p.value, role: f.r.value } });
        close(); render(); toast(`Added ${r.email}. Share the temporary password with them privately.`);
      } catch (x) { err.append(errBox(x.message)); busy(b, false); }
    } },
      h('label', { class: 'f' }, 'Full name'), h('input', { name: 'nm', required: true, maxlength: 80 }),
      h('label', { class: 'f' }, 'Email'), h('input', { name: 'e', type: 'email', required: true }),
      h('label', { class: 'f' }, 'Temporary password'), pwInput({ name: 'p', required: true, minlength: 12, autocomplete: 'new-password' }), h('p', { class: 'hint' }, 'At least 12 characters. They can change it after signing in.'),
      h('label', { class: 'f' }, 'Role'), h('select', { name: 'r' }, h('option', { value: 'analyst' }, 'Analyst: upload, triage, propose and approve'), h('option', { value: 'member' }, 'Team member: read only, sees alerts assigned to them'), h('option', { value: 'admin' }, 'Admin: everyone\'s alerts, the team and the subscription')),
      err, foot(btn('Cancel', { class: 'btn ghost', onclick: () => close() }), btn('Add teammate', { type: 'submit', class: 'btn pri' })));
    close = modal('Add a teammate', f);
  };
  if (can('teams.manage')) el.actions.append(btn('Add teammate', { class: 'btn pri', onclick: invite }, 'plus'));
  el.append(note('info', 'info', 'People create their own accounts from the sign-in page. Analysts see the logs they upload and the alerts assigned to them; team members see only the alerts assigned to them; administrators see everyone\'s. Payment records and system logs are kept for the RiskByte developer.'),
    h('section', { class: 'sec', css: { marginTop: '28px', borderTop: '0', paddingTop: '0' } }, h('header', { class: 'sec-h' }, h('div', {}, h('h2', {}, 'Members'), h('p', {}, plural(users.length, 'member')))),
      h('div', { class: 'scroll' }, h('table', { class: 'tbl mid' }, h('thead', {}, h('tr', {}, ['Member', 'Role', 'Status', ''].map(t => h('th', {}, t)))),
        h('tbody', {}, users.map(u => {
          const self = u.email === me.email, locked = self || u.developer || !can('teams.manage');
          const rs = u.developer ? pill('p-info nodot', 'Developer') : h('select', { class: 'sm', disabled: locked, 'aria-label': 'Role for ' + u.email, onchange: async e => { try { await api(`/users/${u.id}/role`, { method: 'POST', body: { role: e.target.value } }); toast(`${u.email} is now ${e.target.value}`); } catch (x) { toast(x.message, true); render(); } } },
            [['admin', 'Administrator'], ['analyst', 'Analyst'], ['member', 'Team member']].map(([r, l]) => h('option', { value: r }, l)));
          if (!u.developer) rs.value = u.role;
          return h('tr', {}, h('td', {}, h('div', { class: 'member' }, h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials(u.name || u.email)),
              h('div', {}, h('b', {}, (u.name || u.email.split('@')[0]) + (self ? ' (you)' : '')), h('div', { class: 'cell-sub' }, u.developer ? 'RiskByte developer, managed by RiskByte' : u.email)))), h('td', {}, rs),
            h('td', {}, u.locked ? h('span', { class: 'status-dot bad' }, 'Locked for 5 min') : h('span', { class: 'status-dot' }, 'Active')),
            h('td', { class: 'act' }, locked ? null : btn('Remove', { class: 'btn sm danger', onclick: async () => { if (!(await confirmBox(`Remove ${u.email}?`, 'They will be signed out immediately and can no longer sign in.', 'Remove'))) return; try { await api('/users/' + u.id, { method: 'DELETE' }); toast(`Removed ${u.email}`); render(); } catch (x) { toast(x.message, true); } } })));
        }))))));
}
function confirmBox(title, text, yes) {
  return new Promise(res => {
    let close, answered = false;
    const done = v => { answered = true; close(); res(v); };
    close = modal(title, h('div', {}, h('p', { class: 'lead' }, text),
      foot(btn('Cancel', { class: 'btn ghost', onclick: () => done(false) }), btn(yes, { class: 'btn danger', onclick: () => done(true) }))));
    const obs = new MutationObserver(() => { if (!answered && !document.querySelector('.modal')) { obs.disconnect(); res(false); } });
    obs.observe(document.body, { childList: true });
  });
}

// ---------- subscription ----------
const money = (n, c = 'PKR') => { try { return new Intl.NumberFormat('en-US', { style: 'currency', currency: c, currencyDisplay: c === 'PKR' || c === 'INR' ? 'code' : 'symbol', maximumFractionDigits: 0 }).format(n).replace(/^([A-Z]{3})\s?/, '$1 '); } catch { return `${c} ${nf(n)}`; } };
// Order states. Only "paid" (verified by RiskByte) is ever shown as successful.
const ORDER_ST = { awaiting_payment: ['Pending', 'p-warn'], pending_verification: ['Under review', 'p-info'], paid: ['Verified', 'p-ok'], rejected: ['Rejected', 'p-bad'], failed: ['Failed', 'p-bad'] };
const orderPill = o => pill((ORDER_ST[o.status] || ['', 'p-mut'])[1], (ORDER_ST[o.status] || [o.status])[0]);
function track(o) {
  const st = o.status, sent = ['pending_verification', 'paid', 'rejected'].includes(st);
  const steps = [
    ['done', 'Order created', when(o.created)],
    [sent ? 'done' : st === 'failed' ? 'fail' : 'now', st === 'failed' ? 'Payment failed' : 'Payment sent', sent ? (o.method_label ? `${o.method_label}${o.txn && o.method !== 'demo' ? ', ref ' + o.txn : ''}` : 'Payment details sent for review') : st === 'failed' ? 'Try again or choose another method.' : 'Waiting for your payment details'],
    [st === 'paid' ? 'done' : st === 'pending_verification' ? 'now' : st === 'rejected' ? 'fail' : '', st === 'rejected' ? 'Payment rejected' : 'Under review', st === 'rejected' ? (o.note || 'We could not match this payment.') + ' Check the reference and send it again.' : 'RiskByte matches the payment against its account'],
    [st === 'paid' ? 'done' : '', 'Verified', st === 'paid' ? (o.paid ? `Plan switched on ${when(o.paid)}` : 'Plan switched on') : 'Your plan switches on after this step'],
  ];
  return h('ol', { class: 'track' }, steps.map(([c, t, d]) => h('li', { class: c }, h('span', { class: 'k' }, c === 'done' ? icon('check', 12) : c === 'fail' ? icon('x', 12) : null), h('div', {}, h('b', {}, t), d ? h('span', {}, d) : null))));
}
let billCycle = 'monthly';
async function pBilling(el) {
  const b = await api('/billing'); const admin = can('billing.purchase'), dev = can('payments.view_sensitive');
  me.sub = { active: b.active, status: b.status, plan_name: b.plan_name, days_left: b.days_left, expires: b.expires };
  const head = b.status === 'free'
    ? (b.lapsed ? note('warn', 'billing', `Your ${b.lapsed_plan} plan has ended, so this workspace is on the Free plan now. Your data is kept; renew to lift the limits.`) : null)
    : b.active ? null
    : note('warn', 'billing', b.status === 'expired'
      ? (admin ? 'Your subscription has ended, so RiskByte is paused. Choose a plan and activate it to carry on; your data is kept.' : 'Your organisation\'s subscription has ended. Ask your administrator to renew it; your data is kept.')
      : (admin ? 'Choose a plan for your organisation to start using RiskByte. Once RiskByte verifies your payment, the plan switches on automatically.' : 'Your organisation has not activated a RiskByte subscription yet. Ask your administrator to choose a plan.'));
  const STP = { free: ['Free', 'p-info'], active: ['Active', 'p-ok'], trial: ['Trial', 'p-info'], expired: ['Expired', 'p-bad'], none: ['No plan', 'p-mut'] };
  const copyWs = h('button', { type: 'button', class: 'iconbtn', title: 'Copy workspace ID', 'aria-label': 'Copy workspace ID', onclick: () => { navigator.clipboard && navigator.clipboard.writeText(b.workspace_id); toast('Workspace ID copied'); } }, icon('copy', 14));
  const meterOf = (used, cap, label) => h('div', {}, h('span', { class: 'v' }, nf(used), cap ? h('span', {}, ` / ${nf(cap)}`) : null), h('span', { class: 'l' }, label),
    cap ? h('div', { class: 'bar' }, h('i', { class: used >= cap ? 'b4' : used / cap >= .8 ? 'b2' : '', css: { width: Math.min(100, Math.round(100 * used / cap)) + '%' } })) : null);
  const summary = h('section', { class: 'plan-sum' },
    h('div', {}, h('div', { class: 'nm' }, h('b', {}, b.plan_name), pill((STP[b.status] || STP.none)[1], (STP[b.status] || STP.none)[0])),
      h('p', { class: 'sub' }, b.status === 'free' ? `Every feature, with ${b.limits.uploads} uploads and ${nf(b.limits.events)} events a month. Limits reset on the 1st.`
        : b.active ? `${b.status === 'trial' ? 'Trial' : 'Plan'} active until ${day(b.expires, 'long')}${b.days_left != null ? `, ${plural(b.days_left, 'day')} left` : ''}.`
        : b.expires ? `Ended on ${day(b.expires, 'long')}.` : 'No plan has been activated yet.'),
      h('div', { class: 'ws mut small', css: { marginTop: '10px' } }, 'Workspace ID', h('span', { class: 'mono tx2' }, b.workspace_id), copyWs)),
    h('div', { class: 'usage' }, meterOf(b.used_seats, b.seats, b.seats ? 'Users' : 'Users, no limit'),
      b.status === 'free' ? [meterOf(b.usage.uploads, b.limits.uploads, 'Uploads this month'), meterOf(b.usage.events, b.limits.events, 'Events this month')] : null));
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Billing period' },
    ['monthly', 'yearly'].map(c => h('button', { type: 'button', class: billCycle === c ? 'on' : '', 'aria-pressed': String(billCycle === c), onclick: () => { billCycle = c; render(); } }, c === 'monthly' ? 'Monthly' : 'Yearly, 2 months free')));
  const countrySel = can('settings.manage') && b.countries ? h('label', { class: 'country' }, icon('globe', 15), h('span', { class: 'sr' }, 'Organisation country'), h('select', { onchange: async e => {
      try { const p = await api('/billing/profile', { method: 'POST', body: { country: e.target.value } }); toast(`Prices now in ${p.currency}.`); render(); } catch (x) { toast(x.message, true); } } },
    b.countries.map(c => h('option', { value: c.code, selected: c.code === b.country || null }, `${c.name} (${c.currency})`)))) : null;
  const order = async (p, bt) => {
    busy(bt, true, 'Creating order…');
    try { const o = await api('/billing/orders', { method: 'POST', body: { plan: p.id, cycle: billCycle } }); busy(bt, false); payModal(o, b); }
    catch (x) { busy(bt, false); toast(x.message, true); }
  };
  const plans = sec('Plans', `Prices in ${b.currency_name}. ${admin ? (b.country_chosen ? 'Prices and payment methods follow your organisation country.' : 'Based on where you are connecting from. Change the country if your organisation is elsewhere.') : ''}`, [countrySel, seg],
    h('div', { class: 'plans' }, b.plans.map(p => {
      const cur = b.active && b.plan === p.id;
      const cta = p.id === 'free' ? h('p', { class: 'foot' }, cur ? 'Upgrade at any time. Your data stays where it is.' : 'Every workspace falls back to Free if a paid plan ends.')
        : admin ? (() => { const bt = btn(cur ? 'Renew ' + p.name : 'Choose ' + p.name, { class: 'btn block ' + (p.id === 'professional' ? 'pri' : ''), onclick: () => order(p, bt) }); return bt; })() : h('p', { class: 'foot' }, 'Your administrator can change the plan.');
      return h('div', { class: 'plan' + (cur ? ' cur' : '') },
        h('div', { class: 'plan-h' }, h('b', {}, p.name), cur ? pill('p-info nodot', 'Current plan') : p.id === 'professional' ? h('span', { class: 'tag' }, 'Most teams') : null),
        p.id === 'free' ? h('div', { class: 'price' }, h('b', {}, money(0, p.currency)), h('span', {}, 'forever')) : h('div', { class: 'price' }, h('b', {}, money(billCycle === 'yearly' ? p.yearly : p.monthly, p.currency)), h('span', {}, billCycle === 'yearly' ? 'per year' : 'per month')),
        h('p', { class: 'about' }, p.about),
        h('ul', { class: 'feat' }, (p.id === 'free' ? [p.seats_label, `${b.free_limits.uploads} uploads and ${nf(b.free_limits.events)} events a month`, 'All detection rules and the SOC agent', 'Sample incident to explore', 'Community support']
          : [p.seats_label, 'Unlimited uploads and events', 'All detection rules and the SOC agent', 'Password-confirmed responses', 'Signed audit trail and export', p.id === 'enterprise' ? 'Priority support and onboarding' : 'Email support']).map(t => h('li', {}, icon('check', 13), t))),
        cta);
    })));
  const licErr = h('div');
  const lic = h('form', { class: 'lic', onsubmit: async e => {
    e.preventDefault(); licErr.replaceChildren(); const bt = lic.querySelector('button[type=submit]');
    if (!lic.k.value.trim().startsWith('RB1.')) { lic.k.setAttribute('aria-invalid', 'true'); return licErr.append(errBox('A licence key starts with RB1. Paste the whole key from your email.')); }
    busy(bt, true, 'Activating…');
    try { const st = await api('/billing/activate', { method: 'POST', body: { licence: lic.k.value } }); toast(`${st.plan_name} plan activated. Welcome to RiskByte.`); me.sub = { ...st }; location.hash = '#/overview'; render(); }
    catch (x) { licErr.append(errBox(x.message)); busy(bt, false); }
  } },
    h('label', { class: 'f', for: 'lic-k' }, 'Licence key'),
    h('textarea', { id: 'lic-k', name: 'k', rows: 3, required: true, spellcheck: 'false', placeholder: 'RB1.…', oninput: e => e.target.removeAttribute('aria-invalid') }), licErr,
    btn('Activate licence', { type: 'submit', class: 'btn pri' }, 'key'));
  const review = b.orders ? b.orders.filter(o => o.status === 'pending_verification').length : 0;
  const cols = dev ? [['Reference'], ['Plan'], ['Amount', 'num'], ['Paid with'], ['Placed by'], ['Status'], ['Created'], ['']] : [['Reference'], ['Plan'], ['Amount', 'num'], ['Status'], ['Created'], ['']];
  const orders = b.orders && b.orders.length ? sec(dev ? 'Payments to review' : 'Orders and payments',
    dev ? `${review ? plural(review, 'payment') + ' waiting for you. ' : ''}Verify a payment once it reaches the RiskByte account; that switches the plan on straight away.` : 'Click an order to see where it is in verification.', null,
    h('div', { class: 'scroll' }, h('table', { class: 'tbl mid click' }, h('thead', {}, h('tr', {}, cols.map(([t, c]) => h('th', { class: c }, t)))),
      h('tbody', {}, b.orders.map(o => h('tr', { tabindex: 0, onclick: e => { if (!e.target.closest('button')) orderModal(o, b); }, onkeydown: e => { if (e.key === 'Enter') orderModal(o, b); } },
        h('td', { class: 'mono' }, o.ref), h('td', {}, `${o.plan_name}`, h('div', { class: 'cell-sub' }, o.cycle === 'yearly' ? 'Yearly' : 'Monthly')), h('td', { class: 'num' }, money(o.amount, o.currency)),
        dev ? [h('td', {}, o.txn ? [o.method_label, h('div', { class: 'cell-sub mono' }, `${o.bank ? o.bank + ', ' : ''}${o.txn}`)] : h('span', { class: 'dim' }, 'Not sent')), h('td', { class: 'tx2' }, o.created_by)] : null,
        h('td', {}, orderPill(o), o.status === 'rejected' && o.note ? h('div', { class: 'cell-sub' }, o.note) : null),
        h('td', { class: 'mut' }, when(o.created)),
        h('td', { class: 'act' }, dev && o.status === 'pending_verification' ? btn('Review', { class: 'btn sm pri', onclick: () => orderModal(o, b) })
          : o.status === 'awaiting_payment' && admin ? btn('Pay', { class: 'btn sm pri', onclick: () => payModal(o, b) }) : btn(o.status === 'paid' ? 'Receipt' : 'Details', { class: 'btn sm ghost', onclick: () => orderModal(o, b) }))))))))
    : null;
  el.append(head ? h('div', { css: { marginBottom: '28px' } }, head) : null, summary, plans,
    admin ? sec('Have a licence key?', 'Plans switch on by themselves once RiskByte verifies your payment. If RiskByte sent you a licence key instead, paste it here. It only works for this workspace.', null, lic) : null, orders);
}
function orderModal(o, b) {
  let close;
  const dev = can('payments.verify'), sensitive = can('payments.view_sensitive'), buyer = can('billing.purchase');
  const MSG = { paid: 'Payment verified and the plan is on.', pending_verification: 'RiskByte is checking this payment. It is not confirmed yet.', awaiting_payment: 'No payment has been sent for this order yet.', rejected: o.note || 'This payment could not be matched.' };
  const rows = [['Reference', h('span', { class: 'mono' }, o.ref)], ['Amount', money(o.amount, o.currency)], ['Plan', `${o.plan_name}, ${o.cycle}`], ['Workspace', h('span', { class: 'mono' }, b.workspace_id)]];
  if (sensitive) rows.push(['Paid with', o.txn || o.status === 'paid' ? `${o.method_label || '–'}${o.bank ? ', ' + o.bank : ''}` : 'Not sent yet'], ['Payment reference', o.txn && o.method !== 'demo' ? h('span', { class: 'mono' }, o.txn) : '–'], ['Placed by', o.created_by]);
  rows.push(['Created', when(o.created)], ['Verified', o.status === 'paid' && o.paid ? when(o.paid) : 'Not yet']);
  const err = h('div'), reason = h('textarea', { rows: 2, maxlength: 200, placeholder: 'What the buyer should check, for example: no JazzCash payment with this reference', 'aria-label': 'Reason for rejecting' });
  const rejectBox = h('div', { css: { display: 'none', marginTop: '18px' } }, h('label', { class: 'f' }, 'Why is it rejected? The buyer sees this.'), reason);
  const act = async (bt, path, body, done) => { err.replaceChildren(); busy(bt, true, 'Saving…'); try { await api(`/billing/orders/${o.id}/${path}`, { method: 'POST', body }); close(); toast(done); render(); } catch (x) { err.append(errBox(x.message)); busy(bt, false); } };
  const rejectBtn = btn('Reject', { class: 'btn danger', onclick: e => { if (rejectBox.style.display === 'none') { rejectBox.style.display = ''; reason.focus(); e.currentTarget.lastChild.textContent = 'Reject payment'; return; } act(e.currentTarget, 'reject', { reason: reason.value }, `Rejected ${o.ref}. The buyer can send the payment again.`); } });
  const body = h('div', {},
    h('div', { class: 'row', css: { marginBottom: '18px' } }, orderPill(o), h('span', { class: 'mut small' }, MSG[o.status] || '')),
    h('dl', { class: 'receipt' }, rows.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
    h('h3', { css: { marginBottom: '14px' } }, 'Progress'), track(o), rejectBox, err,
    foot(btn('Close', { class: 'btn ghost', onclick: () => close() }),
      dev && o.status === 'pending_verification' ? [rejectBtn, btn('Verify payment', { class: 'btn pri', onclick: e => act(e.currentTarget, 'verify', {}, `Verified ${o.ref}. The ${o.plan_name} plan is on.`) }, 'check')]
      : !buyer ? null : o.status === 'awaiting_payment' ? btn('Pay now', { class: 'btn pri', onclick: () => { close(); payModal(o, b); } }) : o.status === 'pending_verification' || o.status === 'rejected' || o.status === 'failed' ? btn(o.status === 'rejected' ? 'Send payment again' : 'Update payment details', { class: 'btn', onclick: () => { close(); payModal(o, b); } }) : null));
  close = modal(`Order ${o.ref}`, body);
}
function payModal(o, b) {
  const err = h('div');
  const mine = b.all_methods.filter(m => m.where === 'all' || m.where === (o.currency === 'PKR' ? 'pk' : 'intl'));
  b = { ...b, methods: mine }; let pick = (mine.find(m => m.id === o.method) || mine[0]).id;
  const groups = [...new Set(b.methods.map(m => m.group))];
  const detail = h('div', { class: 'paydetail' });
  const tiles = h('div', { class: 'paygroups', role: 'radiogroup', 'aria-label': 'Payment method' }, groups.map(g => h('div', { class: 'paygroup' }, h('span', {}, g),
    h('div', { class: 'paytiles' }, b.methods.filter(m => m.group === g).map(m => h('button', { type: 'button', class: 'paytile', role: 'radio', 'data-m': m.id, onclick: () => { pick = m.id; show(); } }, m.label))))));
  const f = h('form', { onsubmit: async e => {
    e.preventDefault(); err.replaceChildren(); const bt = f.querySelector('button[type=submit]');
    if (f.bk && !f.bk.value) return fieldErr(f, 'bk', 'Choose the bank you paid from.', err);
    if (!f.t.value.trim()) return fieldErr(f, 't', 'Enter the reference from your receipt so we can find the payment.', err);
    busy(bt, true, 'Sending…');
    try { await api(`/billing/orders/${o.id}/payment`, { method: 'POST', body: { method: pick, reference: f.t.value, bank: f.bk ? f.bk.value : '' } }); close(); toast(`Payment details sent for ${o.ref}. It is now under review; your plan switches on once RiskByte verifies it.`); render(); }
    catch (x) { err.append(errBox(x.message)); busy(bt, false); }
  } });
  function show() {
    const m = b.methods.find(x => x.id === pick);
    tiles.querySelectorAll('.paytile').forEach(t => { const on = t.dataset.m === pick; t.classList.toggle('on', on); t.setAttribute('aria-checked', String(on)); });
    detail.replaceChildren(...[
      h('div', { class: 'payee' }, h('b', {}, `Send ${money(o.amount, o.currency)} with ${m.label}. `), m.payee, ' Quote ', h('b', { class: 'mono' }, o.ref), ' as the reference.'),
      m.bank ? [h('label', { class: 'f', for: 'pay-bk' }, 'Bank you paid from'), h('select', { id: 'pay-bk', name: 'bk', required: true }, h('option', { value: '' }, 'Choose your bank'), b.banks.map(x => h('option', { value: x, selected: x === o.bank || null }, x)))] : null,
      h('label', { class: 'f', for: 'pay-t' }, m.ref), h('input', { id: 'pay-t', name: 't', required: true, maxlength: 60, autocomplete: 'off', value: o.txn && o.method === pick ? o.txn : null, placeholder: 'As shown on your receipt' })].flat().filter(Boolean));
  }
  let close;
  f.append(tiles, detail, err,
    foot(btn('Cancel', { class: 'btn ghost', onclick: () => close() }),
      b.payment_mode === 'demo' ? btn('Pay now (demo)', { class: 'btn', onclick: async e => { busy(e.currentTarget, true, 'Paying…'); try { const st = await api(`/billing/orders/${o.id}/demo-pay`, { method: 'POST' }); close(); me.sub = { ...st }; toast(`${st.plan_name} plan activated (demo payment).`); location.hash = '#/overview'; render(); } catch (x) { err.replaceChildren(errBox(x.message)); busy(e.currentTarget, false); } } }) : null,
      btn('Send for review', { type: 'submit', class: 'btn pri' })));
  show();
  close = modal(`Pay for ${o.plan_name}`, x => h('div', { class: 'paywrap' },
    h('aside', { class: 'paysum' },
      h('div', {}, h('div', { class: 'mut small' }, `${o.plan_name} plan, ${o.cycle}`), h('div', { class: 'amt' }, money(o.amount, o.currency))),
      h('dl', {}, h('div', {}, h('dt', {}, 'Order reference'), h('dd', { class: 'mono' }, o.ref)), h('div', {}, h('dt', {}, 'Workspace'), h('dd', { class: 'mono' }, b.workspace_id))),
      track(o)),
    h('div', { class: 'paymain' },
      h('div', { class: 'row', css: { alignItems: 'flex-start', flexWrap: 'nowrap' } }, h('div', { css: { flex: '1' } }, h('h2', {}, 'How would you like to pay?'), h('p', { class: 'mut small', css: { marginTop: '4px' } }, b.instructions)), x),
      b.online ? [h('div', { class: 'online-pay' }, h('div', {}, h('b', {}, 'Pay online now'), h('span', {}, `Card, PayPal or Apple Pay through Paddle.${['PKR', 'AED', 'SAR'].includes(o.currency) ? ' Paddle charges this plan in US dollars, at the USD price shown on the pricing page.' : ''} Your workspace unlocks when the payment is confirmed.`)),
        h('a', { class: 'btn pri', href: `/checkout.html?order=${o.id}` }, 'Pay online')), h('div', { class: 'or' }, 'or pay directly and send us the reference')] : null,
      f)), { raw: true, wide: true });
}

boot();
