/* CareFamily Health Service Worker for Web Push Notifications */

self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  let data = {
    title: '🏥 CareFamily Health Reminder',
    body: 'Time to check your scheduled family medication.',
    url: '/',
    tag: 'carefamily-reminder',
    scheduleId: null,
    actionToken: null,
    image: null,
  };

  if (event.data) {
    try {
      const parsed = event.data.json();
      data = { ...data, ...parsed };
    } catch (err) {
      data.body = event.data.text() || data.body;
    }
  }

  const actions = data.scheduleId
    ? [
        { action: 'markTaken', title: '✅ Mark Taken' },
        { action: 'dismiss', title: 'Dismiss' },
      ]
    : [{ action: 'open', title: 'Open App' }];

  const options = {
    body: data.body,
    icon: '/icons/icon-192.png',
    badge: '/icons/icon-192.png',
    tag: data.tag || 'carefamily-reminder',
    renotify: true,
    requireInteraction: true,
    vibrate: [200, 100, 200],
    actions,
    data: {
      url: data.url || '/',
      scheduleId: data.scheduleId || null,
      actionToken: data.actionToken || null,
    },
  };

  if (data.image && /^https?:\/\//i.test(String(data.image))) {
    options.image = data.image;
  }

  event.waitUntil(self.registration.showNotification(data.title, options));
});

async function focusOrOpenWindow(targetUrl) {
  const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
  for (const client of clientList) {
    if ('focus' in client) {
      client.navigate(targetUrl).catch(() => {});
      return client.focus();
    }
  }
  if (self.clients.openWindow) {
    return self.clients.openWindow(targetUrl);
  }
  return undefined;
}

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const notifData = event.notification.data || {};
  const targetUrl = notifData.url || '/';
  const action = event.action;

  if (action === 'dismiss') {
    return;
  }

  if (action === 'markTaken' && notifData.scheduleId) {
    event.waitUntil(
      (async () => {
        try {
          const res = await fetch('/api/push/mark-taken', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({
              scheduleId: notifData.scheduleId,
              actionToken: notifData.actionToken || null,
            }),
          });

          if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
          }

          const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
          for (const client of clientList) {
            client.postMessage({
              type: 'MEDICATION_MARKED_TAKEN',
              scheduleId: notifData.scheduleId,
            });
          }

          await self.registration.showNotification('✅ Marked Taken', {
            body: 'Medication status updated in CareFamily Health.',
            icon: '/icons/icon-192.png',
            tag: 'carefamily-taken-ack',
          });
        } catch (err) {
          await focusOrOpenWindow(targetUrl);
        }
      })()
    );
    return;
  }

  event.waitUntil(focusOrOpenWindow(targetUrl));
});
