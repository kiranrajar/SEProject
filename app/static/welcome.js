'use strict';
/* Paddle sends the buyer here after a completed checkout. The plan is activated by the webhook, not by this page, so just wait for it. */
(async () => {
  const msg = document.getElementById('msg');
  const say = t => { msg.textContent = t; };
  try {
    const st = await (await fetch('/api/session', { credentials: 'same-origin' })).json();
    if (!st.user) { say('Payment received. Sign in to see your workspace.'); document.getElementById('go').href = '/'; return; }
  } catch { return; }
  for (let i = 0; i < 40; i++) {
    try {
      const b = await (await fetch('/api/billing', { credentials: 'same-origin' })).json();
      if (b.active && b.status !== 'free') { say(`Your ${b.plan_name} plan is active. Welcome to RiskByte.`); return; }
    } catch { /* keep waiting */ }
    await new Promise(res => setTimeout(res, 1500));
  }
  say('Paddle has not confirmed the payment yet. Your Subscription page updates as soon as it does; there is no need to pay again.');
})();
