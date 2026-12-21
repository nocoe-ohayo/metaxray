// Offline shell. Cache-first for same-origin GETs, nothing else.
// Bump CACHE when the shell changes; hashed assets cache themselves
// on first fetch. No cross-origin request is ever made from here —
// the page CSP already says connect-src 'none'.
const CACHE = 'metaxray-shell-v2';
const SHELL = ['./', './index.html', './manifest.webmanifest', './icon-192.png', './icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // index.html is the one must-have; icons/manifest failing (a
    // partial deploy) must not kill the whole offline install.
    await cache.add('./index.html');
    await Promise.allSettled(
      SHELL.filter((u) => u !== './index.html').map((u) => cache.add(u)),
    );
    // The hashed js/css aren't known ahead of time and the first page
    // load happens before this worker controls anything, so pull the
    // asset list out of index.html and precache those too. Without
    // this, "offline after first visit" is a blank page.
    const html = await (await fetch('./index.html')).text();
    const assets = [...html.matchAll(/(?:src|href)=["'](\.\/assets\/[^"']+\.(?:js|css))["']/g)]
      .map((m) => m[1]);
    await Promise.allSettled(assets.map((u) => cache.add(u)));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  // Navigations network-first so a new deploy isn't pinned behind the
  // cache forever; hashed assets are immutable, cache-first is fine.
  if (e.request.mode === 'navigate') {
    e.respondWith(fetch(e.request).then((res) => {
      // Only a real HTML page may become the offline shell. Caching
      // a 404/500 (or a redirect target) as index.html used to pin
      // the error page as the app, offline and online alike.
      const type = res.headers.get('content-type') || '';
      if (res.ok && type.includes('text/html')) {
        const copy = res.clone();
        e.waitUntil(caches.open(CACHE).then((c) => c.put('./index.html', copy)));
      }
      return res;
    }).catch(() => caches.match('./index.html', { ignoreVary: true })));
    return;
  }
  e.respondWith(
    caches.match(e.request, { ignoreSearch: true, ignoreVary: true }).then((hit) => hit || fetch(e.request).then((res) => {
      if (res.ok) {
        const copy = res.clone();
        e.waitUntil(caches.open(CACHE).then((c) => c.put(e.request, copy)));
      }
      return res;
    })),
  );
});
