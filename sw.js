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

  const isCaregiverTaken = data.notificationType === 'caregiver-taken';
  const actions =
    data.scheduleId && !isCaregiverTaken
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

  const notifyActiveClients = async () => {
    if (data.playAlarm === false) return;
    const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of clientList) {
      client.postMessage({
        type: 'PLAY_REMINDER_ALARM',
        title: data.title,
        body: data.body,
        scheduleId: data.scheduleId || null,
        tag: data.tag || 'carefamily-reminder',
      });
    }
  };

  event.waitUntil(
    Promise.all([
      self.registration.showNotification(data.title, options),
      notifyActiveClients(),
    ])
  );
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

async function broadcastAlarmStop(scheduleId = null) {
  const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
  for (const client of clientList) {
    client.postMessage({
      type: 'STOP_REMINDER_ALARM',
      scheduleId,
    });
  }
}

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const notifData = event.notification.data || {};
  const targetUrl = notifData.url || '/';
  const action = event.action;

  if (action === 'dismiss') {
    event.waitUntil(broadcastAlarmStop(notifData.scheduleId || null));
    return;
  }

  if (action === 'markTaken' && notifData.scheduleId) {
    event.waitUntil(
      (async () => {
        await broadcastAlarmStop(notifData.scheduleId);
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

          const data = await res.json().catch(() => ({}));
          const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
          for (const client of clientList) {
            client.postMessage({
              type: 'MEDICATION_MARKED_TAKEN',
              scheduleId: notifData.scheduleId,
            });
          }

          const ackBody =
            data && data.caregiverNotification && data.caregiverNotification.configured && data.caregiverNotification.maskedTo
              ? `Dose logged. Caregiver alert sent to ${data.caregiverNotification.maskedTo}.`
              : 'Medication status updated in CareFamily Health.';

          await self.registration.showNotification('✅ Marked Taken', {
            body: ackBody,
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

  event.waitUntil(
    Promise.all([broadcastAlarmStop(notifData.scheduleId || null), focusOrOpenWindow(targetUrl)])
  );
});
