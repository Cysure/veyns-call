// The Android app signs in through the phone's browser, because its built-in web view has no
// pop-ups or passkeys. Veyns' token arrives here in the URL fragment (never sent to a server)
// and goes back to the app through an intent addressed to the Palmwire package only.
(() => {
  const token = new URLSearchParams(location.hash.slice(1)).get('veyns_token');
  const link = document.getElementById('open');
  if (!token) {
    document.querySelector('h1').textContent = 'Nothing to hand back.';
    document.querySelector('.lede').textContent = 'Start sign-in from the Palmwire app on this phone.';
    link.hidden = true;
    return;
  }
  history.replaceState(null, '', location.pathname);
  link.href = `intent://signin?veyns_token=${encodeURIComponent(token)}#Intent;scheme=palmwire;package=io.palmwire.app;end`;
  location.href = link.href;
})();
