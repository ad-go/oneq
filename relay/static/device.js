'use strict';
// The page a setup code leads to (/enroll#code). The code is after the "#", so the browser does not send it.
const $ = id => document.getElementById(id);
const code = location.hash.slice(1), ua = navigator.userAgent;
const windows = /Windows/.test(ua), android = /Android/.test(ua), mac = !android && /Macintosh/.test(ua);

// one tile per system; the one this page is open on stands out
function installer(href, label, icon, mine) {
  const col = document.createElement('div'), a = document.createElement('a'), i = document.createElement('i'), s = document.createElement('span');
  col.className = 'col';
  a.className = 'btn w-100 h-100 d-flex flex-column align-items-center py-3 ' + (mine ? 'btn-primary' : 'btn-outline-primary');
  a.href = href;
  a.rel = 'noopener noreferrer';
  i.className = 'ph-duotone ph-' + icon + ' fs-1';
  s.className = 'small';
  s.textContent = label;
  a.append(i, s);
  col.append(a);
  $('installers').append(col);
}

function show() {
  if (!/^[a-z2-7]{24}$/.test(code)) {
    $('bad').classList.remove('d-none');
    return;
  }
  const link = 'oneq://' + location.host + '/' + code;
  $('good').classList.remove('d-none');
  $('relay').textContent = location.host;
  $('link').value = link;
  $('copy').addEventListener('click', () => navigator.clipboard.writeText(link).catch(() => $('link').select()));
  if (android || mac) {
    $('open').href = link;
    $('open').classList.remove('d-none');
  }
  fetch('/admin/api/methods').then(r => r.json()).then(m => {
    if (!m.downloads) return;
    const linux = !android && !windows && !mac;
    installer('/enroll/dl/oneq-client-windows-x64~' + location.host.replace(':', '+') + '~' + code + '.msi', 'Windows', 'windows-logo', windows);
    installer(m.downloads + 'oneq-client-android-arm64.apk', 'Android', 'android-logo', android);
    installer(m.downloads + 'oneq-client-macos-x64.tar.gz', 'Mac Intel', 'apple-logo', mac);
    installer(m.downloads + 'oneq-client-macos-arm64.tar.gz', 'Mac Apple silicon', 'apple-logo', mac);
    installer(m.downloads + 'oneqclient_amd64.deb', 'Linux (Debian)', 'linux-logo', linux);
    if (windows) $('windowsHelp').classList.remove('d-none');
  });
}
show();
window.addEventListener('hashchange', () => location.reload());
