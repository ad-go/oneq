'use strict';
// Every value that comes from the relay (names, serials, routes...) is put in the page with textContent or
// as a text node: nodes report some of them before any login, so none of it may be parsed as HTML.
let token = null;
const openTabs = {}; // community -> tab shown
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
const icon = name => h('i', {class: 'bi bi-' + name, 'aria-hidden': 'true'});
const badge = (color, ico, text) => h('span', {class: 'badge rounded-pill text-bg-' + color + ' me-1'}, ico ? icon(ico) : null, ico ? ' ' : null, String(text));
const iconBtn = (color, ico, label, fn, disabled) =>
  h('button', {type: 'button', class: 'btn btn-sm btn-outline-' + color, title: label, 'aria-label': label, disabled, on: {click: fn}}, icon(ico));
const button = (color, ico, label, fn) =>
  h('button', {type: 'button', class: 'btn btn-' + color, on: {click: fn}}, icon(ico), ' ' + label);

function toast(text, color) {
  const t = h('div', {class: 'alert alert-' + (color || 'success')}, icon(color === 'danger' ? 'x-octagon-fill' : 'check-circle-fill'), ' ' + text);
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
const cpath = (comm, rest) => 'c/' + enc(comm) + (rest || '');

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
  const foot = [button('light', 'x-lg', 'Close', closeDialog), ...actions];
  if (submit) foot.push(h('button', {type: 'submit', class: 'btn btn-' + (submit.color || 'primary')}, icon(submit.icon || 'check-lg'), ' ' + submit.label));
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
  return h('label', {class: 'd-block mb-2'}, h('span', {class: 'form-label small text-secondary mb-1 d-block'}, label), input,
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
  openDialog(title, 'trash3-fill', [h('p', {class: 'mb-0'}, message)], [],
    {label: 'Delete', icon: 'trash3', color: 'danger', run: async () => { await run(); closeDialog(); await refresh(); }});
}

// ------------------------------------------------------------------ communities
function communityForm(c) {
  const name = text(c ? c.name : '', {disabled: !!c, maxlength: 64});
  const subnet = text(c ? c.subnet : '', {disabled: !!c, placeholder: '10.20.0.0/24'});
  const mtu = number(c ? c.mtu : 1220, 1000, 1500);
  const max = number(c ? c.max_nodes : 253, 1, 100000);
  openDialog(c ? 'Edit community ' + c.name : 'New community', c ? 'pencil-square' : 'plus-circle-fill', [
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
  openDialog('Delete community ' + c.name, 'exclamation-triangle-fill', [
    h('div', {class: 'alert alert-danger'}, `This removes its ${c.users.length} account(s), ${c.nodes.length} node(s) and all routes, on every federated relay. It cannot be undone.`),
    field('Type the community name to confirm', typed),
  ], [], {label: 'Delete', icon: 'trash3', color: 'danger', run: async () => {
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
    h('td', {}, n.online ? badge('success', 'wifi', 'online') : badge('secondary', 'wifi-off', 'offline')),
    h('td', {}, h('div', {class: 'fw-semibold'}, n.name || '(no name)'), h('div', {class: 'mono text-secondary'}, n.id.slice(0, 8))),
    h('td', {class: 'mono'}, n.ip, h('div', {class: 'text-secondary'}, n.mac)),
    h('td', {}, badge('primary', 'person-fill', n.owner || '—'), n.exit_node ? badge('warning', 'box-arrow-up-right', 'exit') : null,
      c.routes.some(r => r.via === n.id) ? badge('info', 'signpost-split', 'routes') : null),
    h('td', {class: 'actions'},
      iconBtn('primary', 'pencil', 'Edit', () => editNode(c.name, n.id)),
      iconBtn('success', 'download', 'Download settings', () => exportNode(c, n)),
      iconBtn('danger', 'trash3', 'Delete', () => confirmDelete('Delete node', `Delete ${n.name || n.id.slice(0, 8)} (${n.ip})?`,
        () => api('DELETE', cpath(c.name, '/nodes/' + n.id)))))));
  for (const res of c.reservations) rows.push(h('tr', {},
    h('td', {}, badge('warning', 'hourglass-split', 'waiting')),
    h('td', {class: 'fw-semibold'}, res.name), h('td', {class: 'mono'}, res.ip),
    h('td', {}, badge('primary', 'person-fill', res.owner)),
    h('td', {class: 'actions'}, iconBtn('danger', 'trash3', 'Delete reservation', () => confirmDelete('Delete reservation',
      `Delete the reservation ${res.name} (${res.ip})?`, () => api('DELETE', cpath(c.name, '/reservations/' + enc(res.name))))))));
  return [table(['status', 'node', 'address', 'owner', ''], rows, 'No nodes yet.'),
    button('outline-success', 'plus-lg', 'Add node', () => addNode(c))];
}

function addNode(c) {
  const name = text(''), owner = select(c.users.map(u => u.user), c.users[0] && c.users[0].user), ip = text('', {placeholder: 'first free'}), pw = password();
  openDialog('Add node to ' + c.name, 'plus-circle-fill', [
    h('p', {class: 'small text-secondary'}, "Reserves a name and an address and downloads the new device's settings file, encrypted with the account's password (which is not changed)."),
    field('Name', name), field('Owner account', owner), field('IP', ip), field("The account's password", pw),
  ], [], {label: 'Add and download', icon: 'download', run: async () => {
    const r = await api('POST', cpath(c.name, '/nodes'), {name: name.value.trim(), owner: owner.value, ip: ip.value.trim(), account_password: pw.value});
    download(await r.blob(), 'oneq-settings-' + name.value.trim() + '.enc.json');
    closeDialog();
    toast('Node reserved');
    await refresh();
  }});
}

function exportNode(c, n) {
  const pw = password(), phrase = password();
  openDialog('Settings for ' + (n.name || n.id.slice(0, 8)), 'download', [
    h('div', {class: 'alert alert-warning small'}, 'Sets a new password on the account "' + n.owner + '": every device of that account has to use it afterwards. The file is encrypted with the second passphrase (open it with decrypt-export).'),
    field('New account password (min 8)', pw), field('File passphrase (min 8)', phrase),
  ], [], {label: 'Download', icon: 'download', run: async () => {
    const r = await api('POST', cpath(c.name, '/nodes/' + n.id + '/export'), {account_password: pw.value, export_passphrase: phrase.value});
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
      pushResult.textContent = d.sent ? 'Sent to the node.' : 'Not sent: the node has no live control connection.';
    } catch (e) { dialogError(e); }
  };

  openDialog('Edit node', 'pc-display', [
    h('div', {class: 'mono text-secondary mb-2'}, id),
    field('Name', name), field('Owner account', owner), field('IP', ip), field('MAC', mac), exit.row,
    report ? h('div', {class: 'alert alert-info small py-2'}, icon('info-circle'), ' self-reported: ' + report) : null,
    h('h4', {class: 'h6 mt-3'}, icon('signpost-split'), ' Networks routed through this node'),
    ...mine.map(r => h('div', {class: 'd-flex justify-content-between align-items-center mb-1'},
      h('span', {class: 'mono'}, r.cidr + '  (priority ' + r.prio + ')'),
      iconBtn('danger', 'x-lg', 'Remove route', async () => {
        try { await api('DELETE', cpath(comm, '/routes/' + r.cidr.replace('/', '_') + '?via=' + id)); await refresh(true); await editNode(comm, id); }
        catch (e) { dialogError(e); }
      }))),
    h('div', {class: 'input-group input-group-sm'}, cidr, prio, button('outline-primary', 'plus-lg', 'Add', () => addRoute(cidr.value.trim()))),
    suggestions.length ? h('div', {class: 'mt-2 small'}, 'It reports it could also route: ', suggestions.map(net => button('outline-info btn-sm me-1', 'plus', net, () => addRoute(net)))) : null,
    h('details', {class: 'mt-3'}, h('summary', {class: 'fw-semibold'}, icon('send'), ' Push config now'),
      h('p', {class: 'small text-secondary mt-2'}, 'Sent live if the node is connected; not saved here and not retried. Blank fields are left alone. Changing relay URLs can strand the node.'),
      field('Device name override', pushName), field('Serial override', pushSerial), field('Relay URLs, one per line', pushRelays), pushExit.row,
      button('outline-secondary', 'send', 'Push now', push), pushResult),
  ], [], {label: 'Save', run: async () => {
    await api('PUT', cpath(comm, '/nodes/' + id), {name: name.value, owner: owner.value, ip: ip.value, mac: mac.value});
    closeDialog();
    toast('Node saved');
    await refresh();
  }});
}

// ------------------------------------------------------------------ users
function usersTable(c) {
  const rows = c.users.map(u => h('tr', {},
    h('td', {class: 'fw-semibold'}, icon('person-circle'), ' ' + u.user),
    h('td', {}, u.role === 'admin' ? badge('danger', 'star-fill', 'admin') : badge('secondary', 'person', 'user')),
    h('td', {}, badge('info', 'pc-display', u.nodes + ' / ' + u.max_nodes)),
    h('td', {}, u.disabled ? badge('dark', 'slash-circle', 'disabled') : badge('success', 'check-lg', 'active')),
    h('td', {class: 'actions'},
      iconBtn('primary', 'pencil', 'Edit', () => userForm(c, u)),
      iconBtn('danger', 'trash3', 'Delete', () => confirmDelete('Delete account', `Delete the account ${u.user}?`,
        () => api('DELETE', cpath(c.name, '/users/' + enc(u.user))))))));
  return [table(['account', 'role', 'nodes', 'state', ''], rows, 'No accounts yet: a community needs one before a node can join.'),
    button('outline-success', 'person-plus-fill', 'Add account', () => userForm(c, null))];
}
function userForm(c, u) {
  const name = text(u ? u.user : '', {disabled: !!u, maxlength: 64}), pw = password(), role = select(['user', 'admin'], u ? u.role : 'user');
  const max = number(u ? u.max_nodes : 5, 0, 10000), off = check('Disabled', u && u.disabled);
  openDialog(u ? 'Account ' + u.user : 'New account in ' + c.name, u ? 'person-gear' : 'person-plus-fill', [
    field('User name', name), field(u ? 'New password (empty = unchanged)' : 'Password (min 8)', pw), field('Role', role), field('Maximum nodes', max),
    u ? off.row : null,
  ], [], {label: 'Save', run: async () => {
    const body = {role: role.value, max_nodes: Number(max.value)};
    if (u) {
      body.disabled = off.box.checked;
      if (pw.value) body.password = pw.value;
      await api('PUT', cpath(c.name, '/users/' + enc(u.user)), body);
    } else {
      await api('POST', cpath(c.name, '/users'), Object.assign(body, {user: name.value.trim(), password: pw.value}));
    }
    closeDialog();
    toast('Account saved');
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
      h('td', {}, n.exit_capable ? badge('warning', 'box-arrow-up-right', 'exit') : null, (n.routable_nets || []).map(net => badge('info', 'signpost', net))),
      h('td', {}, h('div', {class: 'input-group input-group-sm'}, owner, name)),
      h('td', {class: 'actions'},
        iconBtn('success', 'check-lg', 'Approve', async () => {
          if (!owner.value) return toast('Pick an account to own this node', 'danger');
          try { await api('POST', cpath(c.name, '/nodes/' + n.id + '/approve'), {owner: owner.value, name: name.value}); toast('Node approved'); await refresh(); }
          catch (e) { toast(e.message, 'danger'); }
        }),
        iconBtn('danger', 'x-lg', 'Reject', () => confirmDelete('Reject node', 'Reject ' + (n.device_name || n.id.slice(0, 8)) + '?', () => api('DELETE', cpath(c.name, '/nodes/' + n.id))))));
  });
  return [table(['device', 'reports', 'owner / name', ''], rows, 'Nothing is waiting for approval.')];
}
function routesTable(c) {
  const rows = c.routes.map(r => h('tr', {},
    h('td', {class: 'mono'}, r.cidr), h('td', {}, badge('primary', 'hdd-network', nodeLabel(c, r.via))), h('td', {}, String(r.prio)),
    h('td', {class: 'actions'}, iconBtn('danger', 'trash3', 'Remove', () => confirmDelete('Remove route', `Remove ${r.cidr} via ${nodeLabel(c, r.via)}?`,
      () => api('DELETE', cpath(c.name, '/routes/' + r.cidr.replace('/', '_') + '?via=' + r.via)))))));
  return [table(['network', 'through', 'priority', ''], rows, "No routed networks. Add them from a node's edit window.")];
}

function table(heads, rows, empty) {
  if (!rows.length) return h('p', {class: 'text-secondary'}, icon('inbox'), ' ' + empty);
  return h('div', {class: 'table-responsive'}, h('table', {class: 'table table-hover'},
    h('thead', {}, h('tr', {}, heads.map(x => h('th', {}, x)))), h('tbody', {}, rows)));
}

// ------------------------------------------------------------------ page
function communityCard(c, i) {
  const tabs = [
    ['nodes', 'pc-display', 'Nodes', c.nodes.filter(n => !n.pending).length, nodesTable],
    ['users', 'people-fill', 'Accounts', c.users.length, usersTable],
    ['routes', 'signpost-split', 'Routes', c.routes.length, routesTable],
    ['pending', 'bell-fill', 'Pending', c.nodes.filter(n => n.pending).length, pendingTable],
  ];
  const body = h('div', {class: 'card-body'});
  const nav = h('ul', {class: 'nav nav-tabs card-header-tabs mt-2'});
  const show = key => {
    openTabs[c.name] = key;
    body.replaceChildren(...tabs.find(t => t[0] === key)[4](c).flat());
    for (const a of nav.querySelectorAll('button')) a.classList.toggle('active', a.dataset.tab === key);
  };
  for (const [key, ico, label, count] of tabs) nav.append(h('li', {class: 'nav-item'},
    h('button', {type: 'button', class: 'nav-link', 'data-tab': key, on: {click: () => show(key)}}, icon(ico), ' ' + label + ' ',
      badge(key === 'pending' && count ? 'warning' : 'light', null, count))));
  const card = h('div', {class: 'card comm shadow-sm mb-4 accent-' + (i % 6)},
    h('div', {class: 'card-header'},
      h('div', {class: 'd-flex flex-wrap align-items-center gap-3'},
        h('span', {class: 'bubble comm-icon'}, icon('diagram-3-fill')),
        h('div', {class: 'me-auto'}, h('h3', {class: 'h5 mb-1'}, c.name),
          badge('primary', 'hdd-network', c.subnet), badge('info', 'arrows-expand', 'MTU ' + c.mtu), badge('secondary', 'people', 'max ' + c.max_nodes),
          badge('success', 'wifi', c.nodes.filter(n => n.online).length + ' online')),
        h('div', {},
          iconBtn('primary', 'pencil', 'Edit community', () => communityForm(c)), ' ',
          iconBtn('danger', 'trash3', c.protected ? 'This relay needs this community: it cannot be deleted' : 'Delete community', () => deleteCommunity(c), c.protected))),
      nav),
    body);
  show(openTabs[c.name] || 'nodes');
  return card;
}
function stat(grad, ico, num, label) {
  return h('div', {class: 'col-6 col-lg-3'}, h('div', {class: 'card stat shadow-sm bg-grad-' + grad},
    h('div', {class: 'card-body d-flex justify-content-between align-items-center'},
      h('div', {}, h('div', {class: 'num'}, String(num)), h('div', {}, label)), icon(ico))));
}
async function loadCommunity(name) {
  const c = await (await api('GET', cpath(name))).json();
  for (const k of ['nodes', 'users', 'routes', 'reservations']) c[k] = c[k] || [];
  return c;
}
// keepDialog: refresh the page behind an open dialog
async function refresh(keepDialog) {
  if (!keepDialog && $('dlg').open) closeDialog();
  const d = await (await api('GET', 'overview')).json();
  const comms = await Promise.all(d.communities.map(c => loadCommunity(c.name)));
  comms.sort((a, b) => a.name.localeCompare(b.name));
  const nodes = comms.flatMap(c => c.nodes);
  $('stats').replaceChildren(
    stat('violet', 'diagram-3-fill', comms.length, 'communities'),
    stat('blue', 'pc-display', nodes.filter(n => !n.pending).length, 'nodes'),
    stat('green', 'wifi', nodes.filter(n => n.online).length, 'online here'),
    stat('orange', 'people-fill', comms.reduce((sum, c) => sum + c.users.length, 0), 'accounts'));
  $('comms').replaceChildren(...comms.map(communityCard));
}

// ------------------------------------------------------------------ login
function loggedIn(t) {
  token = t;
  $('login').classList.add('d-none');
  $('overview').classList.remove('d-none');
  $('navActions').classList.remove('d-none');
  refresh().catch(e => toast(e.message, 'danger'));
}
$('passwordBox').addEventListener('submit', async ev => {
  ev.preventDefault();
  $('loginErr').textContent = '';
  const r = await fetch('/admin/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password: $('pw').value, totp: $('totp').value.trim()})});
  if (!r.ok) { $('loginErr').textContent = await r.text(); return; }
  $('pw').value = '';
  loggedIn((await r.json()).token);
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
    if (d.state === 'approved') { loggedIn(d.token); return; }
    if (d.state !== 'pending') { result = d.state; break; }
  }
  btn.disabled = false;
  state.classList.add('d-none');
  err.textContent = result === 'denied' ? 'The login was refused on a device.' : 'No device answered in time.';
});
$('refreshBtn').addEventListener('click', () => refresh().catch(e => toast(e.message, 'danger')));
$('logoutBtn').addEventListener('click', () => location.reload());
$('newCommBtn').addEventListener('click', () => communityForm(null));
fetch('/admin/api/methods').then(r => r.json()).then(m => {
  $('approvalBox').classList.toggle('d-none', !m.approval);
  $('passwordBox').classList.toggle('d-none', !m.password);
});
