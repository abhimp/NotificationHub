'use strict';
/* Notify Hub service worker: shows pushes and opens their link on tap. */

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (ev) => ev.waitUntil(self.clients.claim()));

self.addEventListener('push', (ev) => {
  let data = {};
  try { data = ev.data ? ev.data.json() : {}; } catch { data = { body: ev.data ? ev.data.text() : '' }; }
  const title = data.title || 'Notify Hub';
  const options = {
    body: data.body || '',
    tag: data.id || undefined,
    timestamp: data.ts || Date.now(),
    icon: '/icon-192.png',
    badge: '/badge-72.png',
    data: { url: data.url || '/' },
  };
  ev.waitUntil((async () => {
    await self.registration.showNotification(title, options);
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) w.postMessage({ type: 'push', id: data.id });
  })());
});

self.addEventListener('notificationclick', (ev) => {
  ev.notification.close();
  const raw = (ev.notification.data && ev.notification.data.url) || '/';
  let target;
  try { target = new URL(raw, self.location.origin); } catch { target = new URL('/', self.location.origin); }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') target = new URL('/', self.location.origin);
  ev.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (target.origin === self.location.origin) {
      for (const w of wins) {
        if ('focus' in w) { await w.focus(); return; }
      }
    }
    await self.clients.openWindow(target.href);
  })());
});
