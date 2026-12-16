'use strict';
/* Public pricing page: country-localized prices from Paddle (Paddle.PricePreview) and a one-page checkout overlay per tier.
   Prices shown are exactly Paddle's formatted totals: this page does no price math and no number formatting. */

// ---------- Tiers: edit names, blurbs and features here ----------
// Price IDs are not hard-coded: the server sends them from PADDLE_PRICES, keyed "<plan>:monthly" / "<plan>:yearly".
/**
 * @typedef {Object} Tier
 * @property {'starter'|'professional'|'enterprise'} plan  plan key used by the server and PADDLE_PRICES
 * @property {'Starter'|'Professional'|'Enterprise'} name
 * @property {string} description
 * @property {string[]} features
 * @property {boolean} [featured]
 */
/** @type {Tier[]} */
const TIERS = [
  { plan: 'starter', name: 'Starter', description: 'For a small team starting its first SOC: up to 5 users.',
    features: ['Up to 5 users', 'Unlimited uploads and events', 'All detection rules and the SOC agent', 'Password-confirmed responses', 'Signed audit trail and export', 'Email support'] },
  { plan: 'professional', name: 'Professional', description: 'For growing security teams: up to 20 users.', featured: true,
    features: ['Up to 20 users', 'Unlimited uploads and events', 'All detection rules and the SOC agent', 'Password-confirmed responses', 'Signed audit trail and export', 'Email support'] },
  { plan: 'enterprise', name: 'Enterprise', description: 'For large organisations: unlimited users and priority support.',
    features: ['Unlimited users', 'Unlimited uploads and events', 'All detection rules and the SOC agent', 'Password-confirmed responses', 'Signed audit trail and export', 'Priority support and onboarding'] },
];
const CYCLE = { month: 'monthly', year: 'yearly' };      // toggle value -> server billing cycle
const PER = { month: 'per month', year: 'per year' };

(async () => {
  const $ = id => document.getElementById(id);
  const msg = $('msg');
  const say = t => { msg.textContent = t || ''; msg.hidden = !t; };
  let cfg, st, interval = 'month', previewSeq = 0;
  const cards = new Map();                                 // plan -> { amount, button }

  try {
    [cfg, st] = await Promise.all([getJSON('/api/paddle/config'), getJSON('/api/session')]);
    // Never guess the environment: the server refuses to answer without PADDLE_ENV, and anything unexpected stops here too.
    if (cfg.environment !== 'sandbox' && cfg.environment !== 'production') throw new Error(`Unknown Paddle environment "${cfg.environment}". Online payment is switched off.`);
    if (typeof Paddle === 'undefined') throw new Error('The payment service could not load. Check your connection or ad blocker, then reload the page.');
  } catch (e) { say(e.message); renderTiers(); setButtons(false); return; }

  if (cfg.environment === 'sandbox') Paddle.Environment.set('sandbox');   // live is Paddle's default, so production sets nothing
  Paddle.Initialize({
    token: cfg.token,
    ...(cfg.pw_customer ? { pwCustomer: { id: cfg.pw_customer } } : {}),  // Paddle Retain: the Paddle customer ID (ctm_...), never our own ID or email
    eventCallback: ev => { if (ev.name === 'checkout.closed' || ev.name === 'checkout.error') setButtons(true); },
  });

  renderTiers();
  $('month').onclick = () => setInterval_('month');
  $('year').onclick = () => setInterval_('year');
  await loadPrices();

  function priceId(t, iv = interval) { return cfg && cfg.prices ? cfg.prices[`${t.plan}:${CYCLE[iv]}`] : undefined; }

  function setInterval_(iv) {
    if (iv === interval) return;
    interval = iv;
    for (const k of ['month', 'year']) { $(k).classList.toggle('on', k === iv); $(k).setAttribute('aria-pressed', String(k === iv)); }
    loadPrices();
  }

  async function loadPrices() {
    const seq = ++previewSeq;
    for (const t of TIERS) { const c = cards.get(t.plan); c.amount.textContent = '…'; c.per.textContent = PER[interval]; }
    const items = TIERS.filter(t => priceId(t)).map(t => ({ priceId: priceId(t), quantity: 1 }));
    if (!items.length) { say('Prices are not available right now.'); return; }
    try {
      // Country comes from the server (Vercel's x-vercel-ip-country). When it is missing we send no address and Paddle uses the visitor's IP.
      const res = await Paddle.PricePreview({ items, ...(cfg.country ? { address: { countryCode: cfg.country } } : {}) });
      if (seq !== previewSeq) return;                       // the toggle moved on while this was loading
      const byId = new Map(res.data.details.lineItems.map(li => [li.price.id, li]));
      for (const t of TIERS) {
        const c = cards.get(t.plan), li = byId.get(priceId(t));
        c.amount.textContent = li ? li.formattedTotals.total : 'Not available';
        c.button.dataset.available = li ? '1' : '';
      }
      say(''); setButtons(true);
    } catch (e) {
      if (seq !== previewSeq) return;
      say('Prices could not be loaded. Reload the page to try again.'); setButtons(false);
    }
  }

  async function subscribe(t, button) {
    if (!st || !st.user) { location.href = '/'; return; }      // sign in (or create a workspace) first; orders belong to a workspace
    const shown = priceId(t);
    setButtons(false); button.textContent = 'Opening checkout…'; say('');
    try {
      const order = await postJSON('/api/billing/orders', { plan: t.plan, cycle: CYCLE[interval] });
      const c = await postJSON(`/api/billing/orders/${order.id}/checkout`, {});
      if (c.price_id !== shown) throw new Error('The price for this plan has changed. Reload the page and try again.');
      Paddle.Checkout.open({
        items: [{ priceId: c.price_id, quantity: 1 }],
        customer: { email: c.email },                           // prefill the signed-in user's email
        customData: c.custom_data,                              // order reference and workspace: the webhook uses these to activate the plan
        settings: { displayMode: 'overlay', variant: 'one-page', successUrl: `${location.origin}/welcome?order=${order.id}` },
      });
    } catch (e) { say(e.message); setButtons(true); }
  }

  function setButtons(on) {
    for (const t of TIERS) {
      const c = cards.get(t.plan); if (!c) continue;
      c.button.disabled = !on || !c.button.dataset.available;
      c.button.textContent = st && st.user ? `Subscribe to ${t.name}` : 'Sign in to subscribe';
    }
  }

  function renderTiers() {
    const root = $('tiers'); root.replaceChildren();
    for (const t of TIERS) {
      const amount = el('b', {}, '…'), per = el('span', {}, PER[interval]);
      const button = el('button', { type: 'button', class: 'btn block' + (t.featured ? ' pri' : ''), disabled: '' }, 'Subscribe');
      button.onclick = () => subscribe(t, button);
      cards.set(t.plan, { amount, per, button });
      root.append(el('div', { class: 'plan' },
        el('div', { class: 'plan-h' }, el('b', {}, t.name), t.featured ? el('span', { class: 'tag' }, 'Most teams') : null),
        el('div', { class: 'price' }, amount, per),
        el('p', { class: 'about' }, t.description),
        el('ul', { class: 'feat' }, ...t.features.map(f => el('li', {}, check(), f))),
        button));
    }
  }
})();

async function getJSON(url) {
  const r = await fetch(url, { credentials: 'same-origin' });
  const b = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(b.detail || 'Online payment is not available right now.');
  return b;
}
async function postJSON(url, body) {
  const st = await getJSON('/api/session');                    // fresh CSRF token for the signed-in session
  if (!st.user) throw new Error('Your session has ended. Sign in again, then come back to this page.');
  const r = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF': st.user.csrf }, body: JSON.stringify(body) });
  const b = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(b.detail || 'Something went wrong. Try again.');
  return b;
}
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const k of kids) if (k != null) e.append(k);
  return e;
}
function check() {
  const ns = 'http://www.w3.org/2000/svg', s = document.createElementNS(ns, 'svg'), p = document.createElementNS(ns, 'path');
  s.setAttribute('width', '13'); s.setAttribute('height', '13'); s.setAttribute('viewBox', '0 0 16 16'); s.setAttribute('aria-hidden', 'true');
  p.setAttribute('d', 'M3 8.5l3 3 7-7'); p.setAttribute('fill', 'none'); p.setAttribute('stroke', 'currentColor'); p.setAttribute('stroke-width', '2');
  s.append(p); return s;
}
