'use strict';
// Every value that comes from the relay (names, serials, routes...) is put in the page with textContent or
// as a text node: nodes report some of them before any login, so none of it may be parsed as HTML.
let token = null;
let me = {}; // a community account: {community, user, role}; empty for the relay administrator
const canWrite = () => !me.community || me.role === 'admin';
const openTabs = {}; // community -> tab shown
let communities = []; // what the page shows now
let relayAdmins = []; // accounts without a community (relay administrators only)
// which communities are folded, remembered by this browser
const folded = new Set(JSON.parse(localStorage.getItem('folded') || '[]'));
const saveFolded = () => localStorage.setItem('folded', JSON.stringify([...folded]));
const $ = id => document.getElementById(id);

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = true;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}
const icon = name => h('i', {class: 'ph-duotone ph-' + name, 'aria-hidden': 'true'});
const badge = (color, ico, text) => h('span', {class: `badge fw-medium border bg-${color}-subtle text-${color}-emphasis border-${color}-subtle me-1`}, ico ? icon(ico) : null, ico ? ' ' : null, String(text));
const iconBtn = (color, ico, label, fn, disabled) =>
  h('button', {type: 'button', class: 'btn btn-sm btn-outline-' + color, title: label, 'aria-label': label, disabled, on: {click: fn}}, icon(ico));
const button = (color, ico, label, fn) =>
  h('button', {type: 'button', class: 'btn write btn-' + color, on: {click: fn}}, icon(ico), ' ' + label);

function toast(text, color) {
  const t = h('div', {class: 'alert alert-' + (color || 'success')}, icon(color === 'danger' ? 'x-circle' : 'check-circle'), ' ' + text);
  $('toasts').append(t);
  setTimeout(() => t.remove(), 5000);
}

async function api(method, path, body) {
  const headers = {Authorization: 'Bearer ' + token};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch('/admin/api/' + path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body)});
  if (r.status === 401) { location.reload(); throw new Error('the session expired'); }
  if (!r.ok) throw new Error((await r.text()).trim() || 'HTTP ' + r.status);
  return r;
}
const enc = encodeURIComponent;
// community '' stands for the relay administrators
const cpath = (comm, rest) => comm === '' ? 'admins' + (rest || '').replace(/^\/users/, '') : 'c/' + enc(comm) + (rest || '');

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  h('a', {href: url, download: name}).click();
  URL.revokeObjectURL(url);
}

// ------------------------------------------------------------------ dialog
let dlgSubmit = null;
function openDialog(title, ico, body, actions, submit) {
  $('dlgTitle').replaceChildren(icon(ico), ' ' + title);
  $('dlgBody').replaceChildren(...body.filter(Boolean));
  $('dlgErr').textContent = '';
  dlgSubmit = submit || null;
  const foot = [button('light', 'x', 'Close', closeDialog), ...actions];
  if (submit) foot.push(h('button', {type: 'submit', class: 'btn btn-' + (submit.color || 'primary')}, icon(submit.icon || 'check'), ' ' + submit.label));
  $('dlgFoot').replaceChildren(...foot);
  if (!$('dlg').open) $('dlg').showModal();
  const first = $('dlgBody').querySelector('input:not([disabled]), select');
  if (first) first.focus();
}
function closeDialog() { $('dlg').close(); }
const dialogError = e => { $('dlgErr').textContent = e.message || String(e); };
$('dlgX').addEventListener('click', closeDialog);
$('dlgForm').addEventListener('submit', async ev => {
  ev.preventDefault();
  if (!dlgSubmit) return;
  $('dlgErr').textContent = '';
  try { await dlgSubmit.run(); } catch (e) { dialogError(e); }
});

function field(label, input, help) {
  return h('label', {class: 'fld d-block'}, h('span', {class: 'form-label small text-secondary mb-1 d-block'}, label), input,
    help ? h('span', {class: 'form-text d-block'}, help) : null);
}
const text = (value, extra) => h('input', Object.assign({type: 'text', class: 'form-control', value: value === undefined ? '' : String(value)}, extra));
const password = () => h('input', {type: 'password', class: 'form-control', autocomplete: 'new-password'});
const number = (value, min, max) => h('input', {type: 'number', class: 'form-control', value: String(value), min, max});
const check = (label, checked) => {
  const box = h('input', {type: 'checkbox', class: 'form-check-input', checked});
  return {box, row: h('label', {class: 'form-check form-switch d-block mb-2'}, box, h('span', {class: 'form-check-label'}, label))};
};
const select = (values, current, first) => {
  const s = h('select', {class: 'form-select'});
  if (first !== undefined) s.append(new Option(first, ''));
  for (const v of values) s.append(new Option(v, v));
  s.value = current || '';
  return s;
};

function confirmDelete(title, message, run) {
  openDialog(title, 'trash', [h('p', {class: 'mb-0'}, message)], [],
    {label: 'Delete', icon: 'trash', color: 'danger', run: async () => { await run(); closeDialog(); await refresh(); }});
}

// ------------------------------------------------------------------ communities
function communityForm(c) {
  const name = text(c ? c.name : '', {disabled: !!c, maxlength: 64});
  const subnet = text(c ? c.subnet : '', {disabled: !!c, placeholder: '10.20.0.0/24'});
  const mtu = number(c ? c.mtu : 1220, 1000, 1500);
  const max = number(c ? c.max_nodes : 253, 1, 100000);
  openDialog(c ? 'Edit community ' + c.name : 'New community', c ? 'pencil-square' : 'plus-circle', [
    field('Name', name, c ? null : 'letters, digits and _ . @ -'),
    field('Subnet', subnet, c ? 'name and subnet cannot be changed' : 'IPv4, between /16 and /29'),
    field('MTU', mtu), field('Maximum nodes', max),
  ], [], {label: c ? 'Save' : 'Create', run: async () => {
    const body = {mtu: Number(mtu.value), max_nodes: Number(max.value)};
    if (c) await api('PUT', cpath(c.name), body);
    else await api('POST', 'communities', Object.assign(body, {name: name.value.trim(), subnet: subnet.value.trim()}));
    closeDialog();
    toast(c ? 'Community saved' : 'Community created');
    await refresh();
  }});
}
function deleteCommunity(c) {
  const typed = text('', {placeholder: c.name});
  openDialog('Delete community ' + c.name, 'warning', [
    h('div', {class: 'alert alert-danger'}, `This removes its ${c.users.length} user(s), ${c.nodes.length} node(s) and all routes, on every federated relay. It cannot be undone.`),
    field('Type the community name to confirm', typed),
  ], [], {label: 'Delete', icon: 'trash', color: 'danger', run: async () => {
    if (typed.value !== c.name) throw new Error('the name does not match');
    await api('DELETE', cpath(c.name) + '?confirm=' + enc(c.name));
    closeDialog();
    toast('Community deleted');
    await refresh();
  }});
}

// ------------------------------------------------------------------ nodes
const nodeLabel = (c, id) => { const n = c.nodes.find(x => x.id === id); return n && n.name ? n.name : id.slice(0, 8); };

function nodesTable(c) {
  const rows = c.nodes.filter(n => !n.pending).sort((a, b) => a.ip.localeCompare(b.ip, undefined, {numeric: true})).map(n => h('tr', {},
    h('td', {}, n.online ? badge('success', 'wifi-high', 'online') : badge('secondary', 'wifi-slash', 'offline')),
    h('td', {}, h('div', {class: 'fw-semibold'}, n.name || '(no name)'), h('div', {class: 'mono text-secondary'}, n.id.slice(0, 8))),
    h('td', {class: 'mono'}, n.ip, h('div', {class: 'text-secondary'}, n.mac)),
    h('td', {}, badge('primary', 'user', n.owner || '—'), n.exit_node ? badge('warning', 'arrow-square-out', 'exit') : null,
      c.routes.some(r => r.via === n.id) ? badge('info', 'signpost', 'routes') : null),
    h('td', {class: 'actions'},
      iconBtn('primary', 'pencil-simple', 'Edit', () => editNode(c.name, n.id)),
      iconBtn('success', 'download-simple', 'Download settings', () => exportNode(c, n)),
      iconBtn('danger', 'trash', 'Delete', () => confirmDelete('Delete node', `Delete ${n.name || n.id.slice(0, 8)} (${n.ip})?`,
        () => api('DELETE', cpath(c.name, '/nodes/' + n.id)))))));
  for (const res of c.reservations) rows.push(h('tr', {},
    h('td', {}, badge('warning', 'hourglass-medium', 'waiting')),
    h('td', {class: 'fw-semibold'}, res.name), h('td', {class: 'mono'}, res.ip),
    h('td', {}, badge('primary', 'user', res.owner)),
    h('td', {class: 'actions'}, iconBtn('danger', 'trash', 'Delete reservation', () => confirmDelete('Delete reservation',
      `Delete the reservation ${res.name} (${res.ip})?`, () => api('DELETE', cpath(c.name, '/reservations/' + enc(res.name))))))));
  return [table(['status', 'node', 'address', 'owner', ''], rows, 'No nodes yet.')];
}

// many reservations for one account
function bulkNodeForm(c) {
  const prefix = text('', {placeholder: 'pc-', maxlength: 56}), count = number(5, 1, 200);
  const owner = select(c.users.map(u => u.user), c.users[0] && c.users[0].user);
  openDialog('Add many nodes to ' + c.name, 'plus-circle', [
    h('p', {class: 'small text-secondary'}, "Reserves numbered names and addresses for one account. A device takes one when it joins under that name."),
    field('Name prefix', prefix, 'numbered: pc-001, pc-002…'), field('How many (1-200)', count), field('Owner', owner),
  ], [], {label: 'Create', run: async () => {
    const d = await (await api('POST', cpath(c.name, '/reservations/bulk'),
      {prefix: prefix.value.trim(), count: Number(count.value), owner: owner.value})).json();
    closeDialog();
    toast(d.nodes.length + ' of ' + d.requested + ' nodes reserved');
    await refresh();
  }});
}

function addNode(c) {
  const name = text(''), owner = select(c.users.map(u => u.user), c.users[0] && c.users[0].user), ip = text('', {placeholder: 'first free'}), pw = password();
  openDialog('Add node to ' + c.name, 'plus-circle', [
    h('p', {class: 'small text-secondary'}, "Reserves a name and an address and downloads the new device's settings file, encrypted with the account's password (which is not changed)."),
    field('Name', name), field('Owner', owner), field('IP', ip), field("The owner's password", pw),
  ], [], {label: 'Add and download', icon: 'download-simple', run: async () => {
    const r = await api('POST', cpath(c.name, '/nodes'), {name: name.value.trim(), owner: owner.value, ip: ip.value.trim(), account_password: pw.value});
    download(await r.blob(), 'oneq-settings-' + name.value.trim() + '.enc.json');
    closeDialog();
    toast('Node reserved');
    await refresh();
  }});
}

function exportNode(c, n) {
  const pw = password();
  openDialog('Settings for ' + (n.name || n.id.slice(0, 8)), 'download-simple', [
    h('div', {class: 'alert alert-warning small'}, 'Sets a new password on the account "' + n.owner + '": every device of that account has to use it afterwards. The file is encrypted with it: the client asks for it at import.'),
    field('New account password (min 8)', pw),
  ], [], {label: 'Download', icon: 'download-simple', run: async () => {
    const r = await api('POST', cpath(c.name, '/nodes/' + n.id + '/export'), {account_password: pw.value});
    download(await r.blob(), 'oneq-settings-' + n.id.slice(0, 8) + '.enc.json');
    closeDialog();
    await refresh();
  }});
}

async function editNode(comm, id) {
  const c = await loadCommunity(comm);
  const n = c.nodes.find(x => x.id === id);
  if (!n) return closeDialog();
  const name = text(n.name), owner = select(c.users.map(u => u.user), n.owner), ip = text(n.ip), mac = text(n.mac);
  const exit = check('Exit node (default-route gateway)', n.exit_node);
  exit.box.addEventListener('change', async () => {
    try { await api(exit.box.checked ? 'PUT' : 'DELETE', cpath(comm, '/exit-node/' + id)); toast('Exit node ' + (exit.box.checked ? 'on' : 'off')); await refresh(true); }
    catch (e) { exit.box.checked = !exit.box.checked; dialogError(e); }
  });
  const report = [n.exit_capable ? 'says it can be an exit node' : null, n.device_name ? 'device "' + n.device_name + '"' : null, n.serial ? 'serial ' + n.serial : null].filter(Boolean).join(', ');

  const cidr = text('', {placeholder: '192.168.16.0/24'}), prio = text('', {placeholder: 'priority (100)'});
  const addRoute = async net => {
    try {
      if (!net.includes('/')) throw new Error('use a.b.c.d/prefix, for example 192.168.16.0/24');
      const body = {via: id};
      if (prio.value.trim() !== '') body.prio = parseInt(prio.value, 10);
      await api('PUT', cpath(comm, '/routes/' + net.replace('/', '_')), body);
      await refresh(true);
      await editNode(comm, id);
    } catch (e) { dialogError(e); }
  };
  const mine = c.routes.filter(r => r.via === id);
  const suggestions = (n.routable_nets || []).filter(net => !mine.some(r => r.cidr === net));

  const pushName = text(''), pushSerial = text(''), pushRelays = h('textarea', {class: 'form-control', rows: 2});
  const pushExit = check('Apply exit-node NAT now (needs -manage-nat there)', false);
  const pushResult = h('div', {class: 'small mt-2'});
  const push = async () => {
    const body = {};
    if (pushName.value.trim()) body.device_name = pushName.value.trim();
    if (pushSerial.value.trim()) body.serial = pushSerial.value.trim();
    if (pushExit.box.checked) body.exit_node = true;
    const urls = pushRelays.value.split('\n').map(s => s.trim()).filter(Boolean);
    if (urls.length) body.relay_urls = urls;
    if (!Object.keys(body).length) { pushResult.textContent = 'Fill in at least one field.'; return; }
    try {
      const d = await (await api('POST', cpath(comm, '/nodes/' + id + '/push-config'), body)).json();
      pushResult.textContent = d.sent ? 'Sent to the node.' : 'Not sent: the node has no live connection to this relay. oneqnode and the oneq client service (0.0.19 or newer, Windows, macOS, Linux) take pushed settings; Android does not.';
    } catch (e) { dialogError(e); }
  };

  openDialog('Edit node', 'desktop', [
    h('div', {class: 'mono text-secondary mb-2'}, id),
    field('Name', name), field('Owner', owner), field('IP', ip), field('MAC', mac), exit.row,
    report ? h('div', {class: 'alert alert-info small py-2'}, icon('info'), ' self-reported: ' + report) : null,
    h('h4', {class: 'h6 mt-3'}, icon('signpost'), ' Networks routed through this node'),
    ...mine.map(r => h('div', {class: 'd-flex justify-content-between align-items-center mb-1'},
      h('span', {class: 'mono'}, r.cidr + '  (priority ' + r.prio + ')'),
      iconBtn('danger', 'x', 'Remove route', async () => {
        try { await api('DELETE', cpath(comm, '/routes/' + r.cidr.replace('/', '_') + '?via=' + id)); await refresh(true); await editNode(comm, id); }
        catch (e) { dialogError(e); }
      }))),
    h('div', {class: 'input-group input-group-sm'}, cidr, prio, button('outline-primary', 'plus', 'Add', () => addRoute(cidr.value.trim()))),
    suggestions.length ? h('div', {class: 'mt-2 small'}, 'It reports it could also route: ', suggestions.map(net => button('outline-info btn-sm me-1', 'plus', net, () => addRoute(net)))) : null,
    h('details', {class: 'mt-3'}, h('summary', {class: 'fw-semibold'}, icon('paper-plane-tilt'), ' Push config now'),
      h('p', {class: 'small text-secondary mt-2'}, 'Sent live if the node is connected; not saved here and not retried. Blank fields are left alone. Changing relay URLs can strand the node.'),
      field('Device name override', pushName), field('Serial override', pushSerial), field('Relay URLs, one per line', pushRelays), pushExit.row,
      button('outline-secondary', 'paper-plane-tilt', 'Push now', push), pushResult),
  ], [], {label: 'Save', run: async () => {
    await api('PUT', cpath(comm, '/nodes/' + id), {name: name.value, owner: owner.value, ip: ip.value, mac: mac.value});
    closeDialog();
    toast('Node saved');
    await refresh();
  }});
}

// ------------------------------------------------------------------ users
function usersTable(c) {
  const rows = [...c.users].sort((a, b) => a.user.localeCompare(b.user)).map(u => {
    const owned = c.nodes.filter(n => n.owner === u.user);
    const why = u.protected ? 'This account approves admin logins: it cannot be ' : null;
    const locked = !!(u.protected && me.community); // only the relay administrator touches it
    return h('tr', {class: u.disabled ? 'table-secondary' : null},
      h('td', {class: 'fw-semibold'}, icon('user-circle'), ' ' + u.user, u.protected ? h('span', {class: 'ms-2'}, badge('warning', 'shield-check', 'login approver')) : null),
      h('td', {}, u.role === 'admin' ? badge('danger', 'star', 'admin') : badge('secondary', 'user', 'user')),
      c.name === '' ? null : h('td', {}, badge('info', 'desktop', u.nodes + ' / ' + u.max_nodes),
        h('div', {class: 'small text-secondary'}, owned.map(n => n.name || n.id.slice(0, 8)).join(', '))),
      h('td', {}, u.disabled ? badge('secondary', 'prohibit', 'disabled') : badge('success', 'check', 'active'),
        u.totp ? badge('primary', 'shield-star', '2FA') : null),
      h('td', {class: 'actions'},
        c.name === '' ? null : iconBtn('success', 'device-mobile', 'Add a device: one-time setup code', () => enrollDevice(c, u), locked || u.disabled),
        iconBtn('primary', 'pencil-simple', 'Edit', () => userForm(c, u), locked),
        iconBtn('secondary', 'key', 'Reset password', () => passwordForm(c, u), locked),
        iconBtn('secondary', 'shield-slash', 'Reset 2FA: a new QR code at the next login', () => confirmDelete('Reset 2FA',
          `Forget the authenticator of ${u.user}? A new QR code is shown at the next login.`,
          () => api('DELETE', cpath(c.name, '/users/' + enc(u.user) + '/totp'))), locked || !u.totp),
        u.disabled
          ? iconBtn('success', 'play', 'Enable', () => setDisabled(c, u, false))
          : iconBtn('warning', 'pause', why ? why + 'disabled' : 'Disable', () => setDisabled(c, u, true), u.protected),
        iconBtn('danger', 'trash', why ? why + 'deleted' : u.nodes ? 'Owns nodes: give them to another account first' : 'Delete',
          () => confirmDelete('Delete user', c.name ? `Delete the user ${u.user} from ${c.name}?` : `Delete the administrator ${u.user}?`,
            () => api('DELETE', cpath(c.name, '/users/' + enc(u.user)))), u.protected || u.nodes > 0)));
  });
  return [table(c.name === '' ? ['user', 'role', 'state', ''] : ['user', 'role', 'nodes', 'state', ''], rows, 'No users yet: a community needs one before a node can join.'),
    ...(c.name === '' ? [button('outline-success', 'user-plus', 'New user', () => userForm(c, null))] : [])];
}
function enrollDevice(c, u) {
  const reserved = c.reservations.find(r => r.owner === u.user);
  const name = text(reserved ? reserved.name : '', {maxlength: 64, placeholder: 'the computer\'s own name'});
  openDialog('Add a device for ' + u.user, 'device-mobile', [
    h('p', {class: 'small text-secondary'}, 'Makes a code that sets one device up: it works once, for 24 hours, and does not contain the password.'),
    field('Device name (optional)', name),
  ], [], {label: 'Make the code', icon: 'qr-code', run: async () => {
    const r = await (await api('POST', cpath(c.name, '/users/' + enc(u.user) + '/enroll'), {name: name.value.trim()})).json();
    showEnrollment(u, r);
  }});
}
function showEnrollment(u, r) {
  const value = text(r.page, {readOnly: true, class: 'form-control w-100 mono'});
  const copy = () => navigator.clipboard.writeText(r.page).then(() => toast('Copied'), () => value.select());
  openDialog('Setup code for ' + u.user, 'qr-code', [
    h('div', {class: 'alert alert-warning small'}, 'Shown only now. Whoever has it can set one device up with this account\'s settings.'),
    r.windows ? h('div', {class: 'mb-3'},
      h('div', {class: 'row row-cols-3 g-2'}, [
        ['windows-logo', 'Windows, with the code', r.windows],
        ['android-logo', 'Android', downloadURL + 'oneq-client-android-arm64.apk'],
        ['apple-logo', 'Mac Intel', downloadURL + 'oneq-client-macos-x64.tar.gz'],
        ['apple-logo', 'Mac Apple silicon', downloadURL + 'oneq-client-macos-arm64.tar.gz'],
        ['linux-logo', 'Linux (Debian)', downloadURL + 'oneqclient_amd64.deb'],
      ].map(([ico, label, href]) => h('div', {class: 'col'}, h('a', {class: 'btn btn-outline-primary w-100 h-100 d-flex flex-column align-items-center', href, rel: 'noopener noreferrer'},
        h('i', {class: 'ph-duotone ph-' + ico + ' fs-2'}), h('span', {class: 'small'}, label))))),
      h('div', {class: 'small text-secondary mt-1'}, 'Do not rename the Windows file: the code is in its name.')) : null,
    h('p', {class: 'mb-1'}, 'Send this address to the user, or let the phone scan the QR code: the page has the installer and "Open in oneq".'),
    field('Setup page', value),
    h('div', {class: 'text-center'}, h('img', {src: r.qr, alt: 'QR code of the setup page', class: 'img-fluid'})),
  ], [button('primary', 'clipboard-text', 'Copy the address', copy)]);
}
async function setDisabled(c, u, disabled) {
  try {
    await api('PUT', cpath(c.name, '/users/' + enc(u.user)), {disabled});
    toast(`User ${u.user} ${disabled ? 'disabled' : 'enabled'}`);
    await refresh();
  } catch (e) { toast(e.message, 'danger'); }
}
function passwordForm(c, u) {
  const pw = password(), again = password();
  openDialog('Reset password of ' + u.user, 'key', [
    h('div', {class: 'alert alert-warning small'}, 'Every device signed in with this user has to use the new password.'),
    field('New password (min 8)', pw), field('Repeat it', again),
  ], [], {label: 'Set password', icon: 'key', run: async () => {
    if (pw.value !== again.value) throw new Error('the passwords do not match');
    await api('PUT', cpath(c.name, '/users/' + enc(u.user)), {password: pw.value});
    closeDialog();
    toast('Password changed');
  }});
}
// c: the community, or null to let the dialog ask for it; u: the user being edited, or null for a new one.
// The relay administrator may leave the community empty, for another administrator (role admin only).
function userForm(c, u) {
  const global = !me.community, admins = !!c && c.name === '';
  if (!c && !global && !communities.length) return toast('Create a community first', 'danger');
  const name = text(u ? u.user : '', {disabled: !!u, maxlength: 64}), pw = password();
  const role = select(['user', 'admin'], u ? u.role : admins ? 'admin' : 'user');
  role.disabled = admins;
  const comm = h('select', {class: 'form-select', disabled: !!c});
  const max = number(u && !admins ? u.max_nodes : 5, 0, 10000), off = check('Disabled', u && u.disabled);
  off.box.disabled = !!(u && u.protected);
  const maxField = field('Maximum nodes', max);
  const noNodes = () => maxField.classList.toggle('d-none', comm.value === '');
  const fillCommunities = () => {
    const values = communities.map(x => x.name), keep = c ? c.name : comm.value;
    comm.replaceChildren();
    if (global && role.value === 'admin') comm.append(new Option('none: relay administrator', ''));
    for (const v of values) comm.append(new Option(v, v));
    comm.value = c || values.includes(keep) ? keep : comm.options.length ? comm.options[0].value : '';
    noNodes();
  };
  fillCommunities();
  if (!c && communities.length) comm.value = communities[0].name;
  noNodes();
  role.addEventListener('change', fillCommunities);
  comm.addEventListener('change', noNodes);
  openDialog(u ? 'Edit user ' + u.user : 'New user', u ? 'user-gear' : 'user-plus', [
    field('User name', name, u ? null : 'letters, digits and _ . @ -'),
    u ? null : field('Password (min 8)', pw),
    field('Role', role),
    field('Community', comm, u ? null : global ? 'Without a community (role admin only) the account manages the whole relay.' : null),
    maxField,
    u ? off.row : null,
  ], [], {label: u ? 'Save' : 'Create', run: async () => {
    const target = comm.value;
    if (target === '' && role.value !== 'admin') throw new Error('choose a community');
    const body = {role: role.value};
    if (target !== '') body.max_nodes = Number(max.value);
    if (u) {
      body.disabled = off.box.checked;
      await api('PUT', cpath(target, '/users/' + enc(u.user)), body);
    } else {
      await api('POST', cpath(target, '/users'), Object.assign(body, {user: name.value.trim(), password: pw.value}));
      if (target !== '') {
        openTabs[target] = 'users';
        folded.delete(target);
        saveFolded();
      }
    }
    closeDialog();
    toast(u ? 'User saved' : 'User created');
    await refresh();
  }});
}
// ------------------------------------------------------------------ pending enrollments and routes
function pendingTable(c) {
  const rows = c.nodes.filter(n => n.pending).map(n => {
    const owner = select(c.users.map(u => u.user), '', 'pick owner…');
    // the reported device name often has spaces a node name may not have: suggest a clean one
    const name = text((n.device_name || '').replace(/[^A-Za-z0-9_.@-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64), {placeholder: 'node name'});
    return h('tr', {},
      h('td', {}, h('div', {class: 'fw-semibold'}, n.device_name || '(unnamed)'), h('div', {class: 'mono text-secondary'}, n.id.slice(0, 8) + (n.serial ? ' · ' + n.serial : ''))),
      h('td', {}, n.exit_capable ? badge('warning', 'arrow-square-out', 'exit') : null, (n.routable_nets || []).map(net => badge('info', 'signpost', net))),
      h('td', {}, h('div', {class: 'input-group input-group-sm'}, owner, name)),
      h('td', {class: 'actions'},
        iconBtn('success', 'check', 'Approve', async () => {
          if (!owner.value) return toast('Pick a user to own this node', 'danger');
          try { await api('POST', cpath(c.name, '/nodes/' + n.id + '/approve'), {owner: owner.value, name: name.value}); toast('Node approved'); await refresh(); }
          catch (e) { toast(e.message, 'danger'); }
        }),
        iconBtn('danger', 'x', 'Reject', () => confirmDelete('Reject node', 'Reject ' + (n.device_name || n.id.slice(0, 8)) + '?', () => api('DELETE', cpath(c.name, '/nodes/' + n.id))))));
  });
  return [table(['device', 'reports', 'owner / name', ''], rows, 'Nothing is waiting for approval.')];
}
function routesTable(c) {
  const rows = c.routes.map(r => h('tr', {},
    h('td', {class: 'mono'}, r.cidr), h('td', {}, badge('primary', 'network', nodeLabel(c, r.via))), h('td', {}, String(r.prio)),
    h('td', {class: 'actions'}, iconBtn('danger', 'trash', 'Remove', () => confirmDelete('Remove route', `Remove ${r.cidr} via ${nodeLabel(c, r.via)}?`,
      () => api('DELETE', cpath(c.name, '/routes/' + r.cidr.replace('/', '_') + '?via=' + r.via)))))));
  return [table(['network', 'through', 'priority', ''], rows, "No routed networks. Add them from a node's edit window.")];
}

function table(heads, rows, empty) {
  if (!rows.length) return h('p', {class: 'text-secondary'}, icon('tray'), ' ' + empty);
  // on a phone each row becomes a block, every value under the name of its column
  for (const row of rows) [...row.children].forEach((td, i) => td.setAttribute('data-label', heads[i] || ''));
  return h('div', {class: 'table-responsive'}, h('table', {class: 'table table-hover stack'},
    h('thead', {}, h('tr', {}, heads.map(x => h('th', {}, x)))), h('tbody', {}, rows)));
}

// many accounts at once; the passwords are shown this one time, to be saved as CSV
function bulkForm(c) {
  const prefix = text('', {placeholder: 'pc-', maxlength: 56}), count = number(10, 1, 200);
  const role = select(['user', 'admin'], 'user'), max = number(5, 0, 10000);
  const nodes = h('input', {type: 'checkbox', class: 'form-check-input', id: 'bulkNodes'});
  const nodePrefix = text('', {placeholder: 'same as the user names', maxlength: 56});
  const nodeField = field('Node name prefix', nodePrefix, 'numbered like the users: each user gets the node with the same number');
  nodeField.classList.add('d-none');
  nodes.addEventListener('change', () => nodeField.classList.toggle('d-none', !nodes.checked));
  openDialog('Add many users to ' + c.name, 'users-three', [
    field('Name prefix', prefix, 'numbered: pc-001, pc-002…'),
    field('How many (1-200)', count), field('Role', role), field('Maximum nodes each', max),
    h('div', {class: 'form-check mb-3'}, nodes, h('label', {class: 'form-check-label', for: 'bulkNodes'}, 'Also create a node for each user')),
    nodeField,
  ], [], {label: 'Create', run: async () => {
    const d = await (await api('POST', cpath(c.name, '/users/bulk'),
      {prefix: prefix.value.trim(), count: Number(count.value), role: role.value, max_nodes: Number(max.value),
        nodes: nodes.checked, node_prefix: nodePrefix.value.trim()})).json();
    const cols = d.users.some(u => u.node) ? ['user', 'password', 'node', 'ip'] : ['user', 'password'];
    const csv = [['community', ...cols].join(','), ...d.users.map(u => [c.name, ...cols.map(k => u[k] || '')].join(','))].join('\r\n') + '\r\n';
    const save = () => download(new Blob([csv], {type: 'text/csv'}), c.name + '-users.csv');
    openTabs[c.name] = 'users';
    await refresh(true);
    openDialog(d.users.length + ' users created', 'check-circle', [
      d.users.length < d.requested ? h('div', {class: 'alert alert-danger'}, `Only ${d.users.length} of ${d.requested} were created.`) : null,
      h('div', {class: 'alert alert-warning'}, 'The passwords are shown only now. Download the file, hand each person their own line and then delete it.'),
      table(cols, d.users.map(u => h('tr', {}, cols.map(k => h('td', {class: k === 'password' ? 'mono' : ''}, u[k] || '')))), ''),
    ], [button('primary', 'file-csv', 'Download CSV', save)]);
  }});
}
// the accounts without a community (shown to relay administrators once there is one)
function adminsCard(users) {
  const c = {name: '', users: users.map(u => Object.assign({nodes: 0, max_nodes: 0}, u)), nodes: []};
  return h('div', {class: 'card comm mb-3'},
    h('div', {class: 'card-header'}, h('h3', {class: 'h5 mb-0'}, icon('shield-star'), ' Relay administrators')),
    h('div', {class: 'card-body'}, usersTable(c).flat()));
}

// ------------------------------------------------------------------ devices with no settings yet
function waitingCard(devices) {
  const rows = devices.map(d => h('tr', {},
    h('td', {class: 'mono fw-semibold'}, d.code), h('td', {}, d.name || '(no name)'), h('td', {}, d.os), h('td', {class: 'mono'}, d.ip),
    h('td', {class: 'actions'}, iconBtn('success', 'paper-plane-tilt', 'Send settings', () => pushForm(d)))));
  return h('div', {class: 'card comm mb-3'},
    h('div', {class: 'card-header'}, h('h3', {class: 'h5 mb-0'}, icon('hourglass-medium'), ' Devices waiting for settings'),
      h('div', {class: 'small text-secondary'}, 'A new client shows its code on screen: check it before sending.')),
    h('div', {class: 'card-body'}, table(['code', 'computer', 'system', 'address', ''], rows, '')));
}
function pushForm(d) {
  const targets = communities.flatMap(c => c.users.filter(u => !u.disabled).map(u => ({c, u: u.user})));
  const who = select(targets.map(t => t.c.name + ' / ' + t.u), targets[0] && targets[0].c.name + ' / ' + targets[0].u);
  const name = text('', {maxlength: 64, placeholder: 'the computer\'s own name'});
  const target = () => targets.find(t => t.c.name + ' / ' + t.u === who.value);
  const reserved = () => { const t = target(); const r = t && t.c.reservations.find(x => x.owner === t.u); name.value = r ? r.name : ''; };
  who.addEventListener('change', reserved);
  reserved();
  openDialog('Send settings to ' + (d.name || d.code), 'paper-plane-tilt', [
    h('p', {class: 'small text-secondary'}, `The device with code ${d.code} (${d.ip}) gets the settings of this account, without the password.`),
    field('Community / user', who), field('Device name (optional)', name),
  ], [], {label: 'Send', icon: 'paper-plane-tilt', run: async () => {
    const t = target();
    if (!t) throw new Error('there is no account to send');
    await api('POST', cpath(t.c.name, '/users/' + enc(t.u) + '/push'), {device: d.id, name: name.value.trim()});
    closeDialog();
    toast('Settings sent: the device takes them in a few seconds');
    await refresh();
  }});
}

// ------------------------------------------------------------------ page
function communityCard(c) {
  const tabs = [
    ['nodes', 'desktop', 'Nodes', c.nodes.filter(n => !n.pending).length, nodesTable],
    ['users', 'users-three', 'Users', c.users.length, usersTable],
    ['routes', 'signpost', 'Routes', c.routes.length, routesTable],
    ['pending', 'bell-ringing', 'Pending', c.nodes.filter(n => n.pending).length, pendingTable],
  ];
  const body = h('div', {class: 'card-body'});
  const nav = h('ul', {class: 'nav nav-tabs card-header-tabs mt-2'});
  const nodeTools = h('li', {class: 'nav-item tab-tools ms-auto write'},
    iconBtn('success', 'plus', 'Add node', () => addNode(c)), iconBtn('success', 'stack-plus', 'Add many nodes', () => bulkNodeForm(c)));
  const userTools = h('li', {class: 'nav-item tab-tools ms-auto write'},
    iconBtn('primary', 'user-plus', 'New user', () => userForm(c, null)), iconBtn('primary', 'users-three', 'Add many users', () => bulkForm(c)));
  const show = key => {
    openTabs[c.name] = key;
    nodeTools.classList.toggle('d-none', key !== 'nodes');
    userTools.classList.toggle('d-none', key !== 'users');
    body.replaceChildren(...tabs.find(t => t[0] === key)[4](c).flat());
    for (const a of nav.querySelectorAll('button')) a.classList.toggle('active', a.dataset.tab === key);
  };
  for (const [key, ico, label, count] of tabs) nav.append(h('li', {class: 'nav-item'},
    h('button', {type: 'button', class: 'nav-link', 'data-tab': key, on: {click: () => show(key)}}, icon(ico), ' ' + label + ' ',
      badge(key === 'pending' && count ? 'warning' : 'secondary', null, count))));
  nav.append(nodeTools, userTools);
  const toggle = h('button', {type: 'button', class: 'btn btn-sm btn-light fold-btn', on: {click: () => fold(!folded.has(c.name))}});
  const fold = closed => {
    if (closed) folded.add(c.name); else folded.delete(c.name);
    saveFolded();
    body.classList.toggle('d-none', closed);
    nav.classList.toggle('d-none', closed);
    toggle.replaceChildren(icon(closed ? 'caret-right' : 'caret-down'));
    toggle.setAttribute('aria-expanded', String(!closed));
    toggle.setAttribute('aria-label', (closed ? 'Expand ' : 'Collapse ') + c.name);
  };
  const card = h('div', {class: 'card comm mb-3'},
    h('div', {class: 'card-header'},
      h('div', {class: 'd-flex flex-wrap align-items-center gap-3'},
        toggle,
        h('span', {class: 'comm-icon'}, icon('tree-structure')),
        h('div', {class: 'me-auto'}, h('h3', {class: 'h5 mb-1 fold-title', on: {click: () => fold(!folded.has(c.name))}}, c.name),
          badge('secondary', 'network', c.subnet), badge('secondary', 'arrows-out-line-vertical', 'MTU ' + c.mtu), badge('secondary', 'users-three', 'max ' + c.max_nodes),
          badge('success', 'wifi-high', c.nodes.filter(n => n.online).length + ' online'),
          badge('secondary', 'users-three', c.users.length + ' users'), badge('secondary', 'desktop', c.nodes.filter(n => !n.pending).length + ' nodes'),
          c.nodes.some(n => n.pending) ? badge('warning', 'bell-ringing', c.nodes.filter(n => n.pending).length + ' pending') : null),
        h('div', {},
          h('span', {class: 'global-only'},
          iconBtn('primary', 'pencil-simple', 'Edit community', () => communityForm(c)), ' ',
          iconBtn('danger', 'trash', c.protected ? 'This relay needs this community: it cannot be deleted' : 'Delete community', () => deleteCommunity(c), c.protected)))),
      nav),
    body);
  show(openTabs[c.name] || 'nodes');
  fold(folded.has(c.name));
  return card;
}
function stat(color, ico, num, label) {
  return h('div', {class: 'col-6 col-lg-3'}, h('div', {class: 'card stat'},
    h('div', {class: 'card-body d-flex align-items-center gap-3'},
      h('span', {class: `stat-icon bg-${color}-subtle text-${color}-emphasis`}, icon(ico)),
      h('div', {}, h('div', {class: 'num'}, String(num)), h('div', {class: 'text-secondary small'}, label)))));
}
async function loadCommunity(name) {
  const c = await (await api('GET', cpath(name))).json();
  for (const k of ['nodes', 'users', 'routes', 'reservations']) c[k] = c[k] || [];
  return c;
}
const showCards = () => $('comms').replaceChildren(...(relayAdmins.length ? [adminsCard(relayAdmins)] : []), ...communities.map(communityCard));
// keepDialog: refresh the page behind an open dialog. auto: the periodic update, which leaves the page alone
// when nothing changed, when a dialog is open or when a newer load has started.
let loads = 0, shown = '';
async function refresh(keepDialog, auto) {
  if (!auto && !keepDialog && $('dlg').open) closeDialog();
  const load = ++loads;
  const d = await (await api('GET', 'overview')).json();
  const comms = await Promise.all(d.communities.map(c => loadCommunity(c.name)));
  comms.sort((a, b) => a.name.localeCompare(b.name));
  const admins = me.community ? [] : (await (await api('GET', 'admins')).json()).users || [];
  const devices = (await (await api('GET', 'waiting')).json()).devices || [];
  const data = JSON.stringify([comms, admins, devices]);
  if (load !== loads || (auto && (data === shown || $('dlg').open))) return;
  shown = data;
  const nodes = comms.flatMap(c => c.nodes);
  $('stats').replaceChildren(
    stat('primary', 'tree-structure', comms.length, 'communities'),
    stat('info', 'desktop', nodes.filter(n => !n.pending).length, 'nodes'),
    stat('success', 'wifi-high', nodes.filter(n => n.online).length, 'online here'),
    stat('warning', 'users-three', comms.reduce((sum, c) => sum + c.users.length, 0), 'users'));
  communities = comms;
  relayAdmins = admins;
  $('waiting').replaceChildren(...(devices.length ? [waitingCard(devices)] : []));
  const scrolled = [...$('comms').querySelectorAll('.table-responsive')].map(t => t.scrollLeft);
  showCards();
  $('comms').querySelectorAll('.table-responsive').forEach((t, i) => { t.scrollLeft = scrolled[i] || 0; });
}
// the page keeps itself up to date while someone can see it
const REFRESH_MS = 5000;
let updating = false;
async function autoRefresh() {
  if (!token || updating || document.hidden || $('dlg').open) return;
  updating = true;
  try { await refresh(false, true); } catch { /* the relay is away for a moment: the next round tries again */ }
  updating = false;
}
setInterval(autoRefresh, REFRESH_MS);
document.addEventListener('visibilitychange', autoRefresh);

// ------------------------------------------------------------------ login
function loggedIn(d) {
  token = d.token;
  me = d.community ? {community: d.community, user: d.user, role: d.role} : {};
  document.body.classList.toggle('scoped', !!me.community);
  document.body.classList.toggle('readonly', !canWrite());
  $('whoami').textContent = me.community ? `${me.user} · ${me.community} · ${me.role === 'admin' ? 'community admin' : 'read only'}` : 'relay administrator';
  $('login').classList.add('d-none');
  $('overview').classList.remove('d-none');
  $('navActions').classList.remove('d-none');
  refresh().catch(e => toast(e.message, 'danger'));
}
let secondStep = false;
function loginStep(second, enroll) {
  secondStep = second;
  $('step1').classList.toggle('d-none', second);
  $('step2').classList.toggle('d-none', !second);
  $('enroll').classList.toggle('d-none', !(enroll && enroll.qr));
  if (enroll && enroll.qr) $('qr').src = enroll.qr; else $('qr').removeAttribute('src');
  $('totpKey').textContent = enroll && enroll.secret || '';
  $('totp').value = '';
  (second ? $('totp') : $('community')).focus();
}
$('backBtn').addEventListener('click', () => { $('loginErr').textContent = ''; $('pw').value = ''; loginStep(false); });
$('passwordBox').addEventListener('submit', async ev => {
  ev.preventDefault();
  $('loginErr').textContent = '';
  if (secondStep && !$('totp').value.trim()) { $('loginErr').textContent = 'Type the 6-digit code.'; return; }
  const r = await fetch('/admin/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({community: $('community').value.trim(), username: $('user').value.trim(), password: $('pw').value, totp: secondStep ? $('totp').value.trim() : ''})});
  if (!r.ok) { $('loginErr').textContent = await r.text(); return; }
  const d = await r.json();
  if (d.totp_required) return loginStep(true, d);
  $('pw').value = '';
  loginStep(false);
  loggedIn(d);
});
$('approvalBtn').addEventListener('click', async () => {
  const state = $('approvalState'), btn = $('approvalBtn'), err = $('loginErr');
  err.textContent = '';
  const r = await fetch('/admin/api/approval', {method: 'POST'});
  if (!r.ok) { err.textContent = await r.text(); return; }
  const q = await r.json();
  btn.disabled = true;
  state.classList.remove('d-none');
  state.textContent = 'Waiting: confirm the login in oneq on one of your devices.';
  const end = Date.now() + q.expires_in * 1000;
  let result = 'expired';
  while (Date.now() < end) {
    await new Promise(done => setTimeout(done, 1500));
    const s = await fetch('/admin/api/approval/status', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id: q.id, secret: q.secret})});
    if (!s.ok) continue;
    const d = await s.json();
    if (d.state === 'approved') { loggedIn({token: d.token}); return; }
    if (d.state !== 'pending') { result = d.state; break; }
  }
  btn.disabled = false;
  state.classList.add('d-none');
  err.textContent = result === 'denied' ? 'The login was refused on a device.' : 'No device answered in time.';
});
$('logoutBtn').addEventListener('click', () => location.reload());
$('newCommBtn').addEventListener('click', () => communityForm(null));
$('newUserBtn').addEventListener('click', () => userForm(null, null));
$('collapseBtn').addEventListener('click', () => {
  const close = communities.some(c => !folded.has(c.name));
  for (const c of communities) if (close) folded.add(c.name); else folded.delete(c.name);
  saveFolded();
  showCards();
});
// ------------------------------------------------------------------ downloads
// file names are those written by packaging/make-downloads.sh
const DOWNLOADS = [
  ['windows-logo', 'Windows (x64)', [['Client', 'oneq-client-windows-x64.msi'], ['Relay', 'oneqrelay-windows-amd64.exe'], ['Relay (ARM64)', 'oneqrelay-windows-arm64.exe']]],
  ['apple-logo', 'macOS', [['Client, Intel', 'oneq-client-macos-x64.tar.gz'], ['Client, Apple Silicon', 'oneq-client-macos-arm64.tar.gz'],
    ['Relay, Intel', 'oneqrelay-macos-amd64'], ['Relay, Apple Silicon', 'oneqrelay-macos-arm64']]],
  ['linux-logo', 'Linux (Debian 13)', [['Client .deb', 'oneqclient_amd64.deb'], ['Relay .deb', 'oneqrelay_amd64.deb'], ['Node .deb', 'oneqnode_amd64.deb'],
    ['Relay, x86-64', 'oneqrelay-linux-amd64'], ['Relay, ARM64', 'oneqrelay-linux-arm64'], ['Node, x86-64', 'oneqnode-linux-amd64'], ['Node, ARM64', 'oneqnode-linux-arm64']]],
  ['android-logo', 'Android (ARM64)', [['Client .apk', 'oneq-client-android-arm64.apk']]],
  ['puzzle-piece', 'Browser extension', [['Chrome, Edge, Brave', 'oneq-browser-chromium.zip'], ['Firefox', 'oneq-browser-firefox.zip']]],
];
const MANUAL = 'https://git.1q.ro/ad-go/oneq/src/branch/main/docs/manual.md';
let downloadURL = '';
const link = (href, ...children) => h('a', {href, target: '_blank', rel: 'noopener noreferrer'}, ...children);
function showDownloads() {
  openDialog('Downloads', 'download-simple', [
    ...DOWNLOADS.map(([ico, os, files]) => h('div', {class: 'mb-3'},
      h('h4', {class: 'h6'}, icon(ico), ' ' + os),
      h('div', {class: 'list-group'}, files.map(([label, file]) => h('a', {class: 'list-group-item list-group-item-action d-flex justify-content-between gap-2',
        href: downloadURL + file, rel: 'noopener noreferrer'}, h('span', {}, label), h('span', {class: 'mono text-secondary text-break'}, file)))))),
    h('p', {class: 'mb-0'}, link(MANUAL, icon('book-open'), ' Installation and setup manual'), ' · ', link(downloadURL + 'SHA256SUMS', 'SHA256SUMS')),
  ], []);
}
$('dlBtn').addEventListener('click', showDownloads);
fetch('/admin/api/methods').then(r => r.json()).then(m => {
  downloadURL = m.downloads || '';
  if (downloadURL && !downloadURL.endsWith('/')) downloadURL += '/';
  $('dlBtn').classList.toggle('d-none', !downloadURL);
  $('approvalBox').classList.toggle('d-none', !m.approval);
  $('passwordBox').classList.toggle('d-none', !m.password);
});
