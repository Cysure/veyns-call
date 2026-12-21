// Sets the colour theme before the page paints, so there is no flash. Dark by default.
(function () {
  var t = null;
  try { t = localStorage.getItem('palmwire-theme'); } catch (e) {}
  document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
})();
