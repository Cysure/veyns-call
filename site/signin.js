// Veyns sign-in for a local Palmwire node. Veyns only accepts registered origins, so the
// ceremony runs here and the token goes back to the node in the URL fragment (never sent
// to any server). The node checks the signature, its own nonce and the palm claim.
(async () => {
  const $ = id => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const KEY = 'veyns-call-return';
  // Only ever hand a token back to a node on this same machine.
  // The Android app's own return page on this site counts too: it passes the token to the app.
  const localNode = url => /^http:\/\/(localhost|127\.0\.0\.1):\d{2,5}\/$/.test(url || '') || url === `${location.origin}/app-return.html`;
  const handBack = (back, token) => location.replace(`${back}#veyns_token=${encodeURIComponent(token)}`);

  let config;
  try {
    config = await (await fetch('/api/config')).json();
    await new Promise((resolve, reject) => {
      const s = Object.assign(document.createElement('script'), { src: `${config.issuer}/veyns.js` });
      s.onload = () => (window.veyns ? resolve() : reject(new Error('Veyns did not load.')));
      s.onerror = () => reject(new Error('Could not reach Veyns.'));
      document.head.appendChild(s);
    });
  } catch (error) {
    $('error').textContent = error.message;
    return;
  }
  // On a phone the Veyns pop-up becomes a separate tab and the hand-back is lost, so phones
  // sign in within this one tab and return to the site root, which forwards back here.
  const phone = /Android|iPhone|iPad/i.test(navigator.userAgent);
  const redirectUri = phone ? `${location.origin}/` : `${location.origin}/signin.html`;
  const opts = { clientId: config.clientId, issuerBase: config.issuer, redirectUri };

  // Coming back from a full-page Veyns redirect (when the pop-up could not be used).
  if (params.has('code') || params.has('error') || params.has('state')) {
    const saved = JSON.parse(sessionStorage.getItem(KEY) || 'null');
    sessionStorage.removeItem(KEY);
    if (!saved || !localNode(saved.back)) { $('error').textContent = 'Open this page from Palmwire on your device.'; return; }
    try {
      // Veyns finishes only on the exact page it returned to; on a phone that is the site root,
      // which forwarded here, so the address is set back to the root first (no reload).
      if (phone) history.replaceState(null, '', '/' + location.search);
      const { token } = await window.veyns.resumeSignin(opts);
      return handBack(saved.back, token);
    } catch (error) {
      $('error').textContent = error.message || 'Veyns could not sign you in.';
      return;
    }
  }

  const nonce = params.get('nonce');
  const back = params.get('return');
  if (!nonce || !/^[\w-]{16,64}$/.test(nonce) || !localNode(back)) {
    $('error').textContent = 'Open this page from Palmwire on your device.';
    return;
  }
  $('go').disabled = false;
  $('go').addEventListener('click', async () => {
    $('error').textContent = '';
    sessionStorage.setItem(KEY, JSON.stringify({ back }));
    try {
      // Signs in right here in the browser with the person's Veyns passkey. Palm comes later,
      // as an approval on their phone for every call.
      const realOpen = window.open;
      if (phone) window.open = () => null; // makes Veyns use its same-tab sign-in
      let token;
      try {
        ({ token } = await window.veyns.signin({ ...opts, nonce, method: 'browser' }));
      } finally {
        window.open = realOpen;
      }
      sessionStorage.removeItem(KEY);
      handBack(back, token);
    } catch (error) {
      if (error.code === 'popup_blocked') $('error').textContent = 'Your browser blocked the Veyns window. Allow pop-ups for this site and try again.';
      else if (error.code !== 'cancelled') $('error').textContent = error.message || 'Veyns could not sign you in.';
    }
  });
})();
