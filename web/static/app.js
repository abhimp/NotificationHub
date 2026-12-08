'use strict';

const TOKEN_KEY = 'notifyhub.token';
const $ = (id) => document.getElementById(id);

// ---------- storage (may throw in private modes) ----------
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } },
  del(k) { try { localStorage.removeItem(k); } catch { /* ignore */ } },
};

// ---------- helpers ----------
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

let toastTimer;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 2800);
}

function ago(iso) {
  if (!iso || iso.startsWith('0001')) return 'never';
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleString();
}

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); }
  catch { toast('Copy failed — select the text manually'); }
}

// ---------- Markdown (safe: builds DOM nodes, never parses HTML) ----------
const safeHref = (u) => { try { const x = new URL(u); return ['http:', 'https:', 'mailto:'].includes(x.protocol) ? x.href : null; } catch { return null; } };

function mdInline(text) {
  const out = [];
  const re = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\*[^*\s][^*]*\*)|(\[[^\]]+\]\([^)\s]+\))|(https?:\/\/[^\s<>()]+)/g;
  let last = 0; let m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    if (m[1]) out.push(h('code', {}, t.slice(1, -1)));
    else if (m[2]) out.push(h('strong', {}, mdInline(t.slice(2, -2))));
    else if (m[3]) out.push(h('em', {}, mdInline(t.slice(1, -1))));
    else if (m[4]) {
      const [, label, href] = t.match(/^\[([^\]]+)\]\(([^)\s]+)\)$/);
      const safe = safeHref(href);
      out.push(safe ? h('a', { href: safe, target: '_blank', rel: 'noopener noreferrer' }, mdInline(label)) : label);
    } else {
      const trail = (t.match(/[.,;:!?]+$/) || [''])[0]; // "see https://x.io." -> link without the dot
      const u = t.slice(0, t.length - trail.length);
      const safe = safeHref(u);
      out.push(safe ? h('a', { href: safe, target: '_blank', rel: 'noopener noreferrer' }, u) : u, trail);
    }
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function renderMarkdown(src) {
  const frag = document.createDocumentFragment();
  const lines = (src || '').replace(/\r\n?/g, '\n').split('\n');
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {
      const code = [];
      for (i++; i < lines.length && !/^```/.test(lines[i]); i++) code.push(lines[i]);
      i++;
      frag.append(h('pre', {}, h('code', {}, code.join('\n'))));
      continue;
    }
    const hd = line.match(/^(#{1,3})\s+(.*)$/);
    if (hd) { frag.append(h(`h${hd[1].length}`, {}, mdInline(hd[2]))); i++; continue; }
    if (/^\s*[-*+]\s+/.test(line) || /^\s*\d+[.)]\s+/.test(line)) {
      const ordered = /^\s*\d/.test(line);
      const list = h(ordered ? 'ol' : 'ul', {});
      while (i < lines.length && (ordered ? /^\s*\d+[.)]\s+/ : /^\s*[-*+]\s+/).test(lines[i])) {
        list.append(h('li', {}, mdInline(lines[i].replace(/^\s*(?:[-*+]|\d+[.)])\s+/, ''))));
        i++;
      }
      frag.append(list);
      continue;
    }
    if (/^>\s?/.test(line)) {
      const q = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) q.push(lines[i++].replace(/^>\s?/, ''));
      frag.append(h('blockquote', {}, mdInline(q.join(' '))));
      continue;
    }
    if (!line.trim()) { i++; continue; }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(```|#{1,3}\s|>|\s*[-*+]\s|\s*\d+[.)]\s)/.test(lines[i])) para.push(lines[i++]);
    frag.append(h('p', {}, mdInline(para.join(' '))));
  }
  return frag;
}

class HttpError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}

async function api(path, { method = 'GET', body } = {}) {
  const headers = {};
  const tok = store.get(TOKEN_KEY);
  if (tok) headers.authorization = `Bearer ${tok}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  if (res.status === 401 && tok && path !== '/api/login') {
    store.del(TOKEN_KEY);
    showLogin('You were logged out.');
    throw new HttpError(401, 'logged out');
  }
  if (!res.ok) throw new HttpError(res.status, data.error || res.statusText);
  return data;
}

function confirmThen(msg, fn) {
  return async () => {
    if (!confirm(msg)) return;
    try { await fn(); } catch (e) { toast(e.message); }
  };
}

// ---------- login ----------
let me = null;
let viewUser = null; // whose data the Inbox/Senders/Devices tabs show

function showLogin(msg) {
  me = null;
  $('app').hidden = true;
  $('login').hidden = false;
  $('status').textContent = '';
  $('login-error').hidden = !msg;
  $('login-error').textContent = msg || '';
}

async function boot() {
  if (!store.get(TOKEN_KEY)) return showLogin();
  try {
    me = await api('/api/me');
  } catch (e) {
    if (e.status === 401) return;
    $('status').textContent = 'offline';
    return;
  }
  viewUser = me.user;
  $('login').hidden = true;
  $('app').hidden = false;
  $('status').textContent = me.role === 'admin' ? `${me.user} (admin)` : me.user;
  $('version').textContent = `Server ${me.version}`;
  $('tab-users-btn').hidden = me.role !== 'admin';
  if (me.role === 'admin') await loadViewing();
  const m = location.hash.match(/^#n=(.+)$/);
  if (m) openMessage(decodeURIComponent(m[1]));
  else showTab(currentTab);
}

// ---------- admin: which user to view ----------
async function loadViewing() {
  const { users } = await api('/api/users');
  const sel = $('viewing-user');
  sel.replaceChildren(...users.map((u) => h('option', { value: u.name, selected: u.name === viewUser }, u.name)));
  if (!users.some((u) => u.name === viewUser)) viewUser = me.user;
}

function scoped(path) {
  if (!me || viewUser === me.user) return path;
  return path + (path.includes('?') ? '&' : '?') + 'user=' + encodeURIComponent(viewUser);
}

// ---------- tabs ----------
let currentTab = 'inbox';
const loaders = { inbox: loadInbox, senders: loadSenders, devices: loadDevices, account: async () => {}, users: loadUsers };

function showTab(name) {
  if (name === 'users' && me.role !== 'admin') name = 'inbox';
  currentTab = name;
  for (const b of document.querySelectorAll('.tabs button')) b.classList.toggle('active', b.dataset.tab === name);
  for (const t of Object.keys(loaders)) $(`tab-${t}`).hidden = t !== name;
  $('detail').hidden = true;
  if (location.hash) history.replaceState(null, '', location.pathname);
  $('viewing').hidden = !(me.role === 'admin' && ['inbox', 'senders', 'devices'].includes(name));
  loaders[name]().catch((e) => { if (e.status !== 401) toast(e.message); });
}

// Inbox and archive
let inboxState = 'active';

function untilText(iso) {
  const ms = new Date(iso).getTime() - Date.now();
  if (ms <= 0) return 'soon';
  const h = Math.round(ms / 3600000);
  return h < 48 ? `in ${Math.max(1, h)} h` : `in ${Math.round(h / 24)} days`;
}

async function archiveMessage(id) { await api(`/api/messages/${id}/archive`, { method: 'POST' }); }
async function deleteMessage(id) { await api(`/api/messages/${id}`, { method: 'DELETE' }); }

async function loadInbox() {
  $('inbox-active').classList.toggle('active', inboxState === 'active');
  $('inbox-archived').classList.toggle('active', inboxState === 'archived');
  $('inbox-note').textContent = inboxState === 'active'
    ? 'Notifications move to the archive when their timer ends.'
    : 'Archived notifications are deleted 30 days after they were archived.';
  const { messages } = await api(scoped(`/api/history?state=${inboxState}`));
  const list = $('inbox-list');
  list.replaceChildren();
  if (!messages.length) return list.append(h('li', { class: 'empty' }, inboxState === 'active' ? 'No notifications.' : 'Archive is empty.'));
  for (const m of messages) {
    const when = inboxState === 'active'
      ? `archives ${untilText(m.expiresAt)}`
      : `deleted ${untilText(new Date(new Date(m.archivedAt).getTime() + 30 * 86400000).toISOString())}`;
    const stop = (fn) => async (ev) => { ev.stopPropagation(); try { await fn(); loadInbox(); } catch (e) { toast(e.message); } };
    list.append(h('li', { class: 'item clickable', onclick: () => openMessage(m.id) },
      h('div', { class: 'head' },
        h('span', { class: 'title' }, m.title ? `${m.senderName} · ${m.title}` : m.senderName),
        h('span', { class: 'meta' }, ago(m.createdAt))),
      h('p', { class: 'body' }, m.body),
      h('div', { class: 'meta' }, [m.description ? 'details · ' : '', m.url ? 'link · ' : '', when].join('')),
      h('div', { class: 'row actions' },
        inboxState === 'active' ? h('button', { class: 'ghost', onclick: stop(() => archiveMessage(m.id)) }, 'Archive') : null,
        h('button', { class: 'ghost danger', onclick: stop(() => deleteMessage(m.id)) }, 'Delete'))));
  }
}

// One notification
async function openMessage(id) {
  let m;
  try { m = await api(`/api/messages/${encodeURIComponent(id)}`); }
  catch (e) { if (e.status !== 401) { toast(e.status === 404 ? 'That notification no longer exists' : e.message); showTab('inbox'); } return; }
  for (const t of Object.keys(loaders)) $(`tab-${t}`).hidden = true;
  $('viewing').hidden = true;
  $('detail').hidden = false;
  $('detail-title').textContent = m.title ? `${m.senderName} · ${m.title}` : m.senderName;
  const archived = m.archivedAt && !m.archivedAt.startsWith('0001');
  $('detail-meta').textContent = `${new Date(m.createdAt).toLocaleString()} · ` +
    (archived ? 'archived' : `archives ${untilText(m.expiresAt)}`);
  $('detail-body').textContent = m.body;
  $('detail-desc').replaceChildren(renderMarkdown(m.description || ''));
  const link = $('detail-link');
  link.replaceChildren();
  const href = m.url ? safeHref(m.url) : null;
  if (href) link.append(h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: 'button' }, 'Open link'), h('span', { class: 'meta' }, href));
  $('detail-archive').hidden = archived;
  $('detail-archive').onclick = async () => { try { await archiveMessage(m.id); toast('Archived'); showTab('inbox'); } catch (e) { toast(e.message); } };
  $('detail-delete').onclick = confirmThen('Delete this notification?', async () => { await deleteMessage(m.id); showTab('inbox'); });
  history.replaceState(null, '', `#n=${encodeURIComponent(m.id)}`);
}

// Senders
function curlBlock(label, cmd) {
  return h('div', { class: 'stack' },
    h('div', { class: 'row between' }, h('b', {}, label),
      h('button', { class: 'ghost', type: 'button', onclick: () => copy(cmd) }, 'Copy')),
    h('pre', {}, cmd));
}

function showSenderToken(r) {
  const origin = location.origin;
  const register = `curl -X POST ${origin}/api/register \\\n  -H "content-type: application/json" \\\n  -d '{"token":"${r.token}"}'`;
  const notify = `curl -X POST ${origin}/api/notify \\\n  -H "authorization: Bearer <senderKey>" \\\n  -H "content-type: application/json" \\\n  -d '{"title":"Hello","body":"It works"}'`;
  const mcp = `claude mcp add --transport http notifyhub ${origin}/mcp \\\n  --header "Authorization: Bearer <senderKey>"`;
  const box = $('sender-result');
  box.replaceChildren(
    h('h3', {}, `One-time token for ${r.name}` + (r.user !== me.user ? ` (user ${r.user})` : '')),
    h('p', { class: 'muted small' }, `Single use. Expires ${new Date(r.expiresAt).toLocaleTimeString()}. It's shown only now.`),
    h('div', { class: 'row' }, h('span', { class: 'secret' }, r.token),
      h('button', { class: 'ghost', type: 'button', onclick: () => copy(r.token) }, 'Copy')),
    curlBlock('1. Exchange for a sender key', register),
    curlBlock('2. Send a notification', notify),
    h('p', { class: 'muted small' }, 'Optional fields: "description" (Markdown, shown in the app), "url" (a link), "expires_in" (e.g. "12h"; default 3 days).'),
    curlBlock('Or use it as an MCP server (e.g. Claude Code)', mcp),
    h('button', { class: 'ghost', type: 'button', onclick: () => { box.hidden = true; } }, 'Done'));
  box.hidden = false;
}

async function loadSenders() {
  const { senders, pending } = await api(scoped('/api/senders'));
  const list = $('sender-list');
  list.replaceChildren();
  if (!senders.length) list.append(h('li', { class: 'empty' }, 'No senders registered.'));
  for (const s of senders) {
    list.append(h('li', { class: `item${s.revoked ? ' revoked' : ''}` },
      h('div', { class: 'head' }, h('span', { class: 'title' }, s.name), h('span', { class: 'meta' }, s.revoked ? 'revoked' : `${s.count} sent`)),
      h('div', { class: 'meta' }, `Last used ${ago(s.lastUsed)}`),
      h('div', { class: 'row actions' },
        s.revoked ? null : h('button', { class: 'ghost danger', onclick: confirmThen(`Revoke ${s.name}? Its key stops working.`, async () => { await api(`/api/senders/${s.id}/revoke`, { method: 'POST' }); loadSenders(); }) }, 'Revoke'),
        s.revoked ? h('button', { class: 'ghost danger', onclick: confirmThen(`Delete ${s.name}?`, async () => { await api(`/api/senders/${s.id}`, { method: 'DELETE' }); loadSenders(); }) }, 'Delete') : null)));
  }
  const pl = $('pending-list');
  pl.replaceChildren();
  $('pending-title').hidden = !pending.length;
  for (const p of pending) {
    pl.append(h('li', { class: 'item' },
      h('div', { class: 'head' }, h('span', { class: 'title' }, p.name), h('span', { class: 'meta' }, `expires ${new Date(p.expiresAt).toLocaleTimeString()}`)),
      h('div', { class: 'row actions' },
        h('button', { class: 'ghost danger', onclick: confirmThen('Cancel this token?', async () => { await api(`/api/pending/${p.id}`, { method: 'DELETE' }); loadSenders(); }) }, 'Cancel'))));
  }
}

// Devices
const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const isStandalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const pushSupported = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;

function b64urlToBytes(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const raw = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

async function pushState() {
  if (!pushSupported) return isIOS && !isStandalone ? 'Open from the Home Screen to enable notifications.' : 'This browser does not support push notifications.';
  if (Notification.permission === 'denied') return 'Notifications are blocked in this browser’s settings.';
  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.getSubscription();
  if (sub && me && me.subscriptions > 0) return 'Notifications are on for this device.';
  return 'Notifications are off for this device.';
}

async function enablePush() {
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') throw new Error('Permission not granted');
  const { publicKey } = await api('/api/vapid');
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  // Resubscribe if the server's VAPID key changed.
  if (sub && sub.options.applicationServerKey) {
    const cur = new Uint8Array(sub.options.applicationServerKey);
    const want = b64urlToBytes(publicKey);
    if (cur.length !== want.length || cur.some((b, i) => b !== want[i])) { await sub.unsubscribe(); sub = null; }
  }
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64urlToBytes(publicKey) });
  await api('/api/subscribe', { method: 'POST', body: { subscription: sub.toJSON() } });
  me = await api('/api/me');
  toast('Notifications enabled');
}

async function loadDevices() {
  me = await api('/api/me');
  const own = viewUser === me.user;
  $('this-device').hidden = !own;
  $('ios-hint').hidden = !(isIOS && !isStandalone);
  $('push-enable').disabled = !pushSupported;
  $('push-state').textContent = await pushState().catch(() => '');

  const { sessions } = await api(scoped('/api/sessions'));
  const list = $('session-list');
  list.replaceChildren();
  if (!sessions.length) list.append(h('li', { class: 'empty' }, 'No logged-in devices.'));
  for (const d of sessions) {
    list.append(h('li', { class: 'item' },
      h('div', { class: 'head' }, h('span', { class: 'title' }, d.name + (d.current ? ' (this device)' : '')),
        h('span', { class: 'meta' }, d.subscriptions ? 'notifications on' : 'notifications off')),
      d.userAgent ? h('div', { class: 'meta' }, d.userAgent) : null,
      h('div', { class: 'meta' }, `Logged in ${ago(d.createdAt)} · seen ${ago(d.lastSeen)}`),
      h('div', { class: 'row actions' },
        h('button', { class: 'ghost danger', onclick: confirmThen(d.current ? 'Log out this device?' : `Log out ${d.name}?`, async () => {
          await api(`/api/sessions/${d.id}`, { method: 'DELETE' });
          if (d.current) { store.del(TOKEN_KEY); return showLogin(); }
          loadDevices();
        }) }, 'Log out'))));
  }
}

// Users (admins)
async function loadUsers() {
  const { users } = await api('/api/users');
  const list = $('user-list');
  list.replaceChildren();
  for (const u of users) {
    list.append(h('li', { class: 'item' },
      h('div', { class: 'head' }, h('span', { class: 'title' }, u.name + (u.name === me.user ? ' (you)' : '')),
        h('span', { class: `badge${u.role === 'admin' ? ' admin' : ''}` }, u.role)),
      h('div', { class: 'meta' }, `${u.sessions} device${u.sessions === 1 ? '' : 's'} · ${u.senders} sender${u.senders === 1 ? '' : 's'} · created ${ago(u.createdAt)}`),
      h('div', { class: 'row actions' },
        h('button', { class: 'ghost', onclick: confirmThen(
          u.role === 'admin' ? `Remove admin rights from ${u.name}?` : `Make ${u.name} an admin?`,
          async () => {
            await api(`/api/users/${encodeURIComponent(u.name)}/role`, { method: 'POST', body: { role: u.role === 'admin' ? 'user' : 'admin' } });
            if (u.name === me.user) return boot(); // own role changed: reload the app
            loadUsers();
          }) }, u.role === 'admin' ? 'Make user' : 'Make admin'),
        h('button', { class: 'ghost', onclick: async () => {
          const pw = prompt(`New password for ${u.name} (at least 8 characters). Their devices will be logged out.`);
          if (!pw) return;
          try { await api(`/api/users/${encodeURIComponent(u.name)}/password`, { method: 'POST', body: { password: pw } }); toast('Password changed'); loadUsers(); }
          catch (e) { toast(e.message); }
        } }, 'Set password'),
        h('button', { class: 'ghost danger', onclick: confirmThen(`Delete ${u.name} and all their senders, devices and notifications?`, async () => {
          await api(`/api/users/${encodeURIComponent(u.name)}`, { method: 'DELETE' });
          if (u.name === me.user) { store.del(TOKEN_KEY); return showLogin(); }
          if (viewUser === u.name) viewUser = me.user;
          await loadViewing();
          loadUsers();
        }) }, 'Delete'))));
  }
}

// ---------- wiring ----------
function wire() {
  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const r = await api('/api/login', { method: 'POST', body: { username: $('login-user').value, password: $('login-pass').value } });
      store.set(TOKEN_KEY, r.token);
      $('login-pass').value = '';
      $('login-error').hidden = true;
      currentTab = 'inbox';
      boot();
    } catch (e) {
      $('login-error').textContent = e.message;
      $('login-error').hidden = false;
    }
  });

  for (const b of document.querySelectorAll('.tabs button')) b.addEventListener('click', () => showTab(b.dataset.tab));
  $('viewing-user').addEventListener('change', () => { viewUser = $('viewing-user').value; showTab(currentTab); });

  $('inbox-refresh').addEventListener('click', () => loadInbox().catch((e) => toast(e.message)));
  $('inbox-active').addEventListener('click', () => { inboxState = 'active'; loadInbox().catch((e) => toast(e.message)); });
  $('inbox-archived').addEventListener('click', () => { inboxState = 'archived'; loadInbox().catch((e) => toast(e.message)); });
  $('inbox-clear').addEventListener('click', confirmThen('Delete every notification in this view?', async () => { await api(scoped(`/api/history?state=${inboxState}`), { method: 'DELETE' }); loadInbox(); }));
  $('detail-back').addEventListener('click', () => showTab('inbox'));

  $('sender-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const r = await api(scoped('/api/senders'), { method: 'POST', body: { name: $('sender-name').value } });
      $('sender-form').reset();
      showSenderToken(r);
      loadSenders();
    } catch (e) { toast(e.message); }
  });

  $('push-enable').addEventListener('click', async () => {
    try { await enablePush(); } catch (e) { toast(e.message); }
    loadDevices().catch(() => {});
  });
  $('push-test').addEventListener('click', async () => {
    try { const r = await api('/api/test', { method: 'POST' }); toast(`Sent to ${r.delivered}/${r.sent} device(s)`); }
    catch (e) { toast(e.message); }
  });

  $('password-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if ($('pw-new').value !== $('pw-repeat').value) { toast('New passwords don’t match'); return; }
    try {
      await api('/api/me/password', { method: 'POST', body: { current: $('pw-current').value, new: $('pw-new').value } });
      $('password-form').reset();
      toast('Password changed; other devices were logged out');
    } catch (e) { toast(e.message); }
  });
  $('logout').addEventListener('click', confirmThen('Log out of this device?', async () => {
    try { await api('/api/logout', { method: 'POST' }); } catch { /* already logged out */ }
    store.del(TOKEN_KEY);
    showLogin();
  }));

  $('user-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/users', { method: 'POST', body: { username: $('user-name').value, password: $('user-pass').value, role: $('user-role').value } });
      $('user-form').reset();
      toast('User created');
      await loadViewing();
      loadUsers();
    } catch (e) { toast(e.message); }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && !$('app').hidden && currentTab === 'inbox' && $('detail').hidden) loadInbox().catch(() => {});
  });
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (ev) => {
      if (!ev.data || $('app').hidden) return;
      if (ev.data.type === 'open' && ev.data.id) openMessage(ev.data.id);
      else if (ev.data.type === 'push' && currentTab === 'inbox' && $('detail').hidden) loadInbox().catch(() => {});
    });
  }
}

// Bump ?v= here and in index.html with every release that changes these files.
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js?v=0.3.3', { scope: '/' }).catch(() => {});
wire();
boot();
