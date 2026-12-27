// FritShield MobileMan service worker — cache-first app shell for /app/*, never touches the internet.
// Bump VERSION together with version.json on every release so clients detect the new worker.
const VERSION = '1.1.1';
const CACHE_PREFIX = 'mobileman-app-';
const CACHE = `${CACHE_PREFIX}${VERSION}`;
const ASSETS = [
  '/app/',
  '/app/index.html',
  '/app/styles.css',
  '/app/app.js',
  '/app/api.js',
  '/app/crypto.js',
  '/app/wan.js',
  '/app/manifest.json',
  '/app/version.json',
  '/app/icons/icon-192.png',
  '/app/icons/icon-512.png',
];

async function precache(cacheName) {
  const cache = await caches.open(cacheName);
  await cache.addAll(ASSETS.map((u) => new Request(u, { cache: 'reload', credentials: 'same-origin' })));
}

self.addEventListener('install', (event) => {
  // No automatic skipWaiting: the page shows an "Update available" banner and asks us to activate.
  event.waitUntil(precache(CACHE).then(() => {
    if (!self.registration.active) return self.skipWaiting(); // first install: take over immediately
    return undefined;
  }));
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  const msg = event.data || {};
  if (msg.type === 'SKIP_WAITING') {
    self.skipWaiting();
  } else if (msg.type === 'REFRESH') {
    // Re-fetch the shell into the current cache (used when sw.js itself did not change).
    event.waitUntil(precache(CACHE)
      .catch(() => {})
      .then(() => { if (event.ports && event.ports[0]) event.ports[0].postMessage({ type: 'REFRESHED' }); }));
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // never proxy foreign origins
  if (!url.pathname.startsWith('/app/')) return; // API (/hive/*) always goes to network
  if (url.pathname === '/app/sw.js') return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const isNav = req.mode === 'navigate';
    const hit = await cache.match(isNav ? '/app/index.html' : req, { ignoreSearch: true });
    if (hit) return hit;
    try {
      const resp = await fetch(req);
      if (resp.ok && resp.type === 'basic') cache.put(req, resp.clone()).catch(() => {});
      return resp;
    } catch (err) {
      if (isNav) {
        const shell = await cache.match('/app/index.html');
        if (shell) return shell;
      }
      return new Response('Offline', { status: 503, headers: { 'Content-Type': 'text/plain' } });
    }
  })());
});

self.addEventListener('push', (event) => {
  // Trust relay only as a wake-up signal: lock-screen-safe generic alert only.
  let severity = 'high';
  try {
    const parsed = event.data ? event.data.json() : {};
    if (parsed && typeof parsed.severity === 'string') severity = parsed.severity;
  } catch (_) { /* ignore malformed push */ }
  event.waitUntil(
    self.registration.showNotification('FritShield Alert', {
      body: `New ${severity.toUpperCase()} security alert. Open MobileMan WAN tab for Host-signed details.`,
      icon: '/app/icons/icon-192.png',
      tag: 'fritshield-wan-wakeup',
      renotify: true,
      data: { url: '/app/#wan', tab: 'wan' },
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const tab = (event.notification.data && event.notification.data.tab) || 'alerts';
  const target = (event.notification.data && event.notification.data.url) || `/app/#${tab}`;
  event.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) {
      if (new URL(c.url).pathname.startsWith('/app/')) {
        c.postMessage({ type: 'open-tab', tab });
        return c.focus();
      }
    }
    return self.clients.openWindow(target);
  })());
});
