'use strict';
/* Opens Paddle's checkout overlay for one order, then waits for the webhook to activate the subscription. */
(async () => {
  const msg = document.getElementById('msg');
  const say = t => { msg.textContent = t; };
  let done = false;
  const id = Number(new URLSearchParams(location.search).get('order'));
  try {
    const st = await (await fetch('/api/session', { credentials: 'same-origin' })).json();
    if (!st.user) { say('Sign in first, then choose a plan on the Subscription page.'); return; }
    const r = await fetch(`/api/billing/orders/${id}/checkout`, { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF': st.user.csrf } });
    const c = await r.json();
    if (!r.ok) { say(c.detail || 'Online payment is not available right now.'); return; }
    if (typeof Paddle === 'undefined') { say('The payment window could not load. Check your connection or ad blocker and try again.'); return; }
    if (c.environment === 'sandbox') Paddle.Environment.set('sandbox');
    Paddle.Initialize({
      token: c.token,
      ...(c.pw_customer ? { pwCustomer: { id: c.pw_customer } } : {}),   // Paddle Retain: the Paddle customer ID (ctm_...), never our own ID or email
      eventCallback: ev => {
        if (ev.name === 'checkout.completed') waitForActivation();
        if (ev.name === 'checkout.closed' && !done) location.href = '/#/billing';
      },
    });
    say(`Paying for ${c.order.plan_name} (${c.order.cycle}), order ${c.order.ref}.`);
    Paddle.Checkout.open({ items: [{ priceId: c.price_id, quantity: 1 }], customer: { email: c.email }, customData: c.custom_data });
  } catch { say('Something went wrong opening the checkout. Go back and try again.'); }
  async function waitForActivation() {
    done = true; say('Payment submitted. Waiting for Paddle to confirm it before your plan is activated…');
    for (let i = 0; i < 40; i++) {
      await new Promise(res => setTimeout(res, 1500));
      try { const b = await (await fetch('/api/billing', { credentials: 'same-origin' })).json(); if (b.active && b.status !== 'free') { location.href = '/#/overview'; return; } } catch { /* keep waiting */ }
    }
    say('Paddle has not confirmed the payment yet. Your order stays under review and the Subscription page updates once it is verified.');
  }
})();
