// A phone's same-tab Veyns sign-in returns to the site root: pass it on to the sign-in page.
if (/[?&](code|state|error)=/.test(location.search)) location.replace('/signin.html' + location.search);

const status = document.getElementById('status');
fetch('/api/config').then(r => r.json()).then(c => {
  status.textContent = c.palm ? 'Palm relay ready' : 'Palm relay is up but not configured yet';
  status.classList.add(c.palm ? 'ok' : 'bad');
}).catch(() => { status.textContent = 'Palm relay unreachable'; status.classList.add('bad'); });

// Highlight the download for the device this page is open on.
const ua = navigator.userAgent;
const os = /Android/i.test(ua) ? 'android' : /Mac OS X|Macintosh/i.test(ua) && !/iPhone|iPad/i.test(ua) ? 'mac' : /Windows/i.test(ua) ? 'win' : '';
const mine = os && document.querySelector(`.dl[data-os="${os}"]`);
if (mine) mine.classList.add('mine');
