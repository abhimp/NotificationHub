'use strict';
/* Notify Hub service worker: shows pushes; a tap opens the notification in the app. */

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
    data: { id: data.id || '' },
  };
  ev.waitUntil((async () => {
    await self.registration.showNotification(title, options);
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) w.postMessage({ type: 'push', id: data.id });
  })());
});

// A tap opens the notification's page in the app (never an external link).
self.addEventListener('notificationclick', (ev) => {
  ev.notification.close();
  const id = (ev.notification.data && ev.notification.data.id) || '';
  const target = new URL(id ? `/#n=${encodeURIComponent(id)}` : '/', self.location.origin).href;
  ev.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) {
      if (new URL(w.url).origin === self.location.origin && 'focus' in w) {
        await w.focus();
        w.postMessage({ type: 'open', id });
        return;
      }
    }
    await self.clients.openWindow(target);
  })());
});
