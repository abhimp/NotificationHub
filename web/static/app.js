'use strict';

const TOKEN_KEY = 'notifyhub.token';
const PAIR_KEY = 'notifyhub.pair';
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

class HttpError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}

async function api(path, { method = 'GET', body, token } = {}) {
  const headers = {};
  const tok = token ?? store.get(TOKEN_KEY);
  if (tok) headers.authorization = `Bearer ${tok}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) throw new HttpError(res.status, data.error || res.statusText);
  return data;
}

function confirmThen(msg, fn) {
  return async () => {
    if (!confirm(msg)) return;
    try { await fn(); } catch (e) { toast(e.message); }
  };
}

// ---------- pairing ----------
let pollTimer;

function showBlocked(msg) {
  $('app').hidden = true;
  $('pairing').hidden = true;
  $('blocked').hidden = false;
  $('blocked-msg').textContent = msg;
  $('status').textContent = '';
}

function showPairing() {
  $('app').hidden = true;
  $('blocked').hidden = true;
  $('pairing').hidden = false;
  $('status').textContent = '';
  startPairing();
}

async function startPairing() {
  clearTimeout(pollTimer);
  $('pair-retry').hidden = true;
  $('pair-code').hidden = true;
  $('pair-help').hidden = true;
  $('pair-admin').hidden = true;
  $('pair-msg').textContent = 'Contacting the hub…';

  // Resume a pending request after a reload instead of making a new one.
  let pending = null;
  try { pending = JSON.parse(store.get(PAIR_KEY) || 'null'); } catch { /* ignore */ }
  if (pending && new Date(pending.expiresAt) > new Date()) return showCode(pending);

  try {
    const r = await api('/api/pair/request', { method: 'POST', body: {}, token: '' });
    if (r.status === 'approved') return paired(r.token);
    store.set(PAIR_KEY, JSON.stringify(r));
    showCode(r);
  } catch (e) {
    $('pair-msg').textContent = `Couldn't start pairing: ${e.message}`;
    $('pair-retry').hidden = false;
  }
}

function showCode(p) {
  $('pair-msg').textContent = 'Approve this code to finish pairing:';
  $('pair-code').textContent = p.code;
  $('pair-code').hidden = false;
  $('pair-help').hidden = false;
  $('pair-admin').hidden = false;
  $('pair-admin-form').onsubmit = async (ev) => {
    ev.preventDefault();
    const key = $('pair-admin-key').value.trim();
    try {
      await api('/api/admin/pair/approve', { method: 'POST', body: { id: p.id }, token: key });
      $('pair-admin-key').value = '';
      poll(p, 0);
    } catch (e) { toast(e.status === 401 ? 'Wrong admin key' : e.message); }
  };
  poll(p, 2500);
}

function poll(p, delay) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(async () => {
    try {
      const r = await api('/api/pair/status', { method: 'POST', body: { id: p.id, poll: p.poll }, token: '' });
      if (r.status === 'approved') return paired(r.token);
      if (r.status === 'expired') {
        store.del(PAIR_KEY);
        $('pair-code').hidden = true;
        $('pair-help').hidden = true;
        $('pair-admin').hidden = true;
        $('pair-msg').textContent = 'The code expired.';
        $('pair-retry').hidden = false;
        return;
      }
    } catch { /* network blip; keep polling */ }
    poll(p, 3000);
  }, delay);
}

function paired(token) {
  clearTimeout(pollTimer);
  store.del(PAIR_KEY);
  store.set(TOKEN_KEY, token);
  toast('Device paired');
  boot();
}

// ---------- main app ----------
let me = null;

async function boot() {
  // With mtls (nginx-verified certificate) or RECEIVER_AUTH=none the server
  // answers without a token; with token mode a 401 leads to pairing.
  try {
    me = await api('/api/admin/me');
  } catch (e) {
    if (e.status === 401) { store.del(TOKEN_KEY); return showPairing(); } // RECEIVER_AUTH=token
    if (e.status === 403) return showBlocked(e.message); // RECEIVER_AUTH=mtls
    $('status').textContent = 'offline';
    $('pairing').hidden = true;
    $('app').hidden = false;
    return;
  }
  $('pairing').hidden = true;
  $('blocked').hidden = true;
  $('app').hidden = false;
  $('status').textContent = me.device ? me.device.name : (me.admin ? 'admin' : '');
  $('pairing-admin').hidden = me.receiverAuth !== 'token';
  $('signout').hidden = me.receiverAuth !== 'token';
  $('cert-admin').hidden = me.receiverAuth !== 'mtls';
  $('cf-admin').hidden = me.receiverAuth !== 'cloudflare';
  const warns = [];
  if (me.receiverAuth === 'none') warns.push('anyone who can reach this hub can manage it (RECEIVER_AUTH=none)');
  if (me.senderAuth === 'none') warns.push('anyone who can reach this hub can send notifications (SENDER_AUTH=none)');
  $('noauth-note').textContent = warns.length ? `Warning: ${warns.join('; ')}.` : '';
  $('noauth-note').hidden = !warns.length;
  $('version').textContent = `Server ${me.version}`;
  showTab(currentTab);
}

let currentTab = 'inbox';
function showTab(name) {
  currentTab = name;
  for (const b of document.querySelectorAll('.tabs button')) b.classList.toggle('active', b.dataset.tab === name);
  for (const t of ['inbox', 'senders', 'device']) $(`tab-${t}`).hidden = t !== name;
  ({ inbox: loadInbox, senders: loadSenders, device: loadDevice })[name]().catch((e) => toast(e.message));
}

// Inbox
async function loadInbox() {
  const { messages } = await api('/api/admin/history');
  const list = $('inbox-list');
  list.replaceChildren();
  if (!messages.length) return list.append(h('li', { class: 'empty' }, 'No notifications yet.'));
  for (const m of messages) {
    list.append(h('li', { class: 'item' },
      h('div', { class: 'head' },
        h('span', { class: 'title' }, m.title ? `${m.senderName} · ${m.title}` : m.senderName),
        h('span', { class: 'meta' }, ago(m.createdAt))),
      h('p', { class: 'body' }, m.body),
      h('div', { class: 'meta' },
        m.url && /^https?:\/\//.test(m.url) ? h('a', { href: m.url, target: '_blank', rel: 'noopener noreferrer' }, m.url) : null,
        ` · delivered ${m.delivered}/${m.sent}`)));
  }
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
  const notify = `curl -X POST ${origin}/api/notify \\\n  -H "authorization: Bearer <senderKey>" \\\n  -H "content-type: application/json" \\\n  -d '{"title":"Hello","body":"It works","url":"${r.url}"}'`;
  const box = $('sender-result');
  box.replaceChildren(
    h('h3', {}, `One-time token for ${r.name}`),
    h('p', { class: 'muted small' }, `Single use. Expires ${new Date(r.expiresAt).toLocaleTimeString()}. It's shown only now.`),
    h('div', { class: 'row' }, h('span', { class: 'secret' }, r.token),
      h('button', { class: 'ghost', type: 'button', onclick: () => copy(r.token) }, 'Copy')),
    curlBlock('1. Exchange for a sender key', register),
    curlBlock('2. Send a notification', notify),
    h('button', { class: 'ghost', type: 'button', onclick: () => { box.hidden = true; } }, 'Done'));
  box.hidden = false;
}

async function loadSenders() {
  const { senders, pending } = await api('/api/admin/senders');
  const list = $('sender-list');
  list.replaceChildren();
  if (!senders.length) list.append(h('li', { class: 'empty' }, 'No senders registered.'));
  for (const s of senders) {
    list.append(h('li', { class: `item${s.revoked ? ' revoked' : ''}` },
      h('div', { class: 'head' }, h('span', { class: 'title' }, s.name), h('span', { class: 'meta' }, s.revoked ? 'revoked' : `${s.count} sent`)),
      h('div', { class: 'meta' }, s.url),
      h('div', { class: 'meta' }, `Last used ${ago(s.lastUsed)}`),
      h('div', { class: 'row actions' },
        s.revoked ? null : h('button', { class: 'ghost danger', onclick: confirmThen(`Revoke ${s.name}? Its key stops working.`, async () => { await api(`/api/admin/senders/${s.id}/revoke`, { method: 'POST' }); loadSenders(); }) }, 'Revoke'),
        s.revoked ? h('button', { class: 'ghost danger', onclick: confirmThen(`Delete ${s.name}?`, async () => { await api(`/api/admin/senders/${s.id}`, { method: 'DELETE' }); loadSenders(); }) }, 'Delete') : null)));
  }
  const pl = $('pending-list');
  pl.replaceChildren();
  $('pending-title').hidden = !pending.length;
  for (const p of pending) {
    pl.append(h('li', { class: 'item' },
      h('div', { class: 'head' }, h('span', { class: 'title' }, p.name), h('span', { class: 'meta' }, `expires ${new Date(p.expiresAt).toLocaleTimeString()}`)),
      h('div', { class: 'meta' }, p.url),
      h('div', { class: 'row actions' },
        h('button', { class: 'ghost danger', onclick: confirmThen('Cancel this token?', async () => { await api(`/api/admin/pending/${p.id}`, { method: 'DELETE' }); loadSenders(); }) }, 'Cancel'))));
  }
}

// Device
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
  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.getSubscription();
  if (Notification.permission === 'denied') return 'Notifications are blocked in this browser’s settings.';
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
  await api('/api/admin/subscribe', { method: 'POST', body: { subscription: sub.toJSON() } });
  me = await api('/api/admin/me');
  toast('Notifications enabled');
}

function showIssuedCert(r) {
  const bytes = Uint8Array.from(atob(r.p12), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/x-pkcs12' }));
  const file = `${r.name.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'device'}.p12`;
  const box = $('cert-result');
  box.replaceChildren(
    h('h3', {}, `Certificate for ${r.name}`),
    h('p', { class: 'muted small' }, `Expires ${new Date(r.notAfter).toLocaleDateString()}. The file and password are shown only now.`),
    h('div', { class: 'row' }, h('a', { href: url, download: file, class: 'button' }, `Download ${file}`)),
    h('div', { class: 'row' }, h('span', {}, 'Password: '), h('span', { class: 'secret' }, r.password),
      h('button', { class: 'ghost', type: 'button', onclick: () => copy(r.password) }, 'Copy')),
    h('p', { class: 'muted small' },
      'Send the file to the new device (AirDrop, email to yourself) and install it. ',
      'iPhone/iPad: open it, then Settings → Profile Downloaded → Install. ',
      'Android: Settings → Security → Install a certificate → VPN & app user certificate. ',
      'Then open this site on that device.'),
    h('button', { class: 'ghost', type: 'button', onclick: () => { URL.revokeObjectURL(url); box.hidden = true; } }, 'Done'));
  box.hidden = false;
}

async function loadDevice() {
  me = await api('/api/admin/me');
  $('device-name').textContent = me.device ? me.device.name : (me.admin && me.receiverAuth !== 'none' ? 'Admin key session' : 'This browser');
  $('ios-hint').hidden = !(isIOS && !isStandalone);
  $('push-enable').disabled = !pushSupported;
  $('push-state').textContent = await pushState().catch(() => '');

  const { devices, pairRequests } = await api('/api/admin/devices');
  const pl = $('pair-list');
  pl.replaceChildren();
  if (!pairRequests.length) pl.append(h('li', { class: 'empty' }, 'No pending requests.'));
  for (const p of pairRequests) {
    pl.append(h('li', { class: 'item' },
      h('div', { class: 'head' }, h('span', { class: 'title mono' }, p.code), h('span', { class: 'meta' }, `expires ${new Date(p.expiresAt).toLocaleTimeString()}`)),
      h('div', { class: 'meta' }, `${p.name} — ${p.userAgent}`),
      h('div', { class: 'row actions' },
        h('button', { onclick: async () => { try { await api('/api/admin/pair/approve', { method: 'POST', body: { id: p.id } }); toast('Approved'); loadDevice(); } catch (e) { toast(e.message); } } }, 'Approve'),
        h('button', { class: 'ghost danger', onclick: async () => { try { await api(`/api/admin/pair/${p.id}`, { method: 'DELETE' }); loadDevice(); } catch (e) { toast(e.message); } } }, 'Reject'))));
  }

  const dl = $('device-list');
  dl.replaceChildren();
  for (const d of devices) {
    dl.append(h('li', { class: `item${d.revoked ? ' revoked' : ''}` },
      h('div', { class: 'head' }, h('span', { class: 'title' }, d.name + (d.current ? ' (this device)' : '')),
        h('span', { class: 'meta' }, d.revoked ? 'revoked' : `${d.subscriptions} subscription${d.subscriptions === 1 ? '' : 's'}`)),
      d.userAgent ? h('div', { class: 'meta' }, d.userAgent) : null,
      d.id !== 'admin' && d.id !== 'open' ? h('div', { class: 'meta' },
        `Added ${ago(d.createdAt)} · seen ${ago(d.lastSeen)}`,
        d.certNotAfter && !d.certNotAfter.startsWith('0001') ? ` · certificate expires ${new Date(d.certNotAfter).toLocaleDateString()}` : '') : null,
      h('div', { class: 'row actions' },
        !d.revoked && d.id !== 'admin' && d.id !== 'open' ? h('button', { class: 'ghost danger', onclick: confirmThen(d.current ? `Revoke ${d.name}? This is the device you're using: you'll lose access from it.` : `Revoke ${d.name}? It loses access immediately.`, async () => { await api(`/api/admin/devices/${d.id}/revoke`, { method: 'POST' }); if (d.current) { store.del(TOKEN_KEY); return boot(); } loadDevice(); }) }, 'Revoke') : null,
        d.revoked || d.id === 'admin' || d.id === 'open' ? h('button', { class: 'ghost danger', onclick: confirmThen(`Remove ${d.name}?`, async () => { await api(`/api/admin/devices/${d.id}`, { method: 'DELETE' }); loadDevice(); }) }, 'Remove') : null)));
  }
}

// ---------- wiring ----------
function wire() {
  for (const b of document.querySelectorAll('.tabs button')) b.addEventListener('click', () => showTab(b.dataset.tab));
  $('pair-retry').addEventListener('click', () => { store.del(PAIR_KEY); startPairing(); });
  $('inbox-refresh').addEventListener('click', () => loadInbox().catch((e) => toast(e.message)));
  $('inbox-clear').addEventListener('click', confirmThen('Clear all notifications from the inbox?', async () => { await api('/api/admin/history', { method: 'DELETE' }); loadInbox(); }));

  $('sender-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const r = await api('/api/admin/senders', { method: 'POST', body: { name: $('sender-name').value, url: $('sender-url').value } });
      $('sender-form').reset();
      showSenderToken(r);
      loadSenders();
    } catch (e) { toast(e.message); }
  });

  $('push-enable').addEventListener('click', async () => {
    try { await enablePush(); } catch (e) { toast(e.message); }
    $('push-state').textContent = await pushState().catch(() => '');
    loadDevice().catch(() => {});
  });
  $('push-test').addEventListener('click', async () => {
    try { const r = await api('/api/admin/test', { method: 'POST' }); toast(`Sent to ${r.delivered}/${r.sent} subscription(s)`); }
    catch (e) { toast(e.message); }
  });
  $('cert-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = ev.submitter;
    if (btn) btn.disabled = true;
    try {
      const r = await api('/api/admin/certs', { method: 'POST', body: { name: $('cert-name').value } });
      $('cert-name').value = '';
      showIssuedCert(r);
      loadDevice();
    } catch (e) { toast(e.message); }
    if (btn) btn.disabled = false;
  });
  $('cf-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const cert = $('cf-cert').value;
    if (/PRIVATE KEY/.test(cert)) { toast('Paste only the certificate, not the private key'); return; }
    try {
      const r = await api('/api/admin/devices', { method: 'POST', body: { name: $('cf-name').value, cert } });
      $('cf-form').reset();
      toast(`Added ${r.name}`);
      loadDevice();
    } catch (e) { toast(e.message); }
  });
  $('approve-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/admin/pair/approve', { method: 'POST', body: { code: $('approve-code').value } });
      $('approve-code').value = '';
      toast('Approved');
      loadDevice();
    } catch (e) { toast(e.message); }
  });
  $('signout').addEventListener('click', confirmThen('Forget this device? You will need to pair again.', async () => {
    store.del(TOKEN_KEY);
    boot();
  }));

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && !$('app').hidden && currentTab === 'inbox') loadInbox().catch(() => {});
  });
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (ev) => {
      if (ev.data && ev.data.type === 'push' && !$('app').hidden && currentTab === 'inbox') loadInbox().catch(() => {});
    });
  }
}

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
wire();
boot();
