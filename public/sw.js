/*
 * DFIR Companion — mobile PWA service worker (#59).
 *
 * Deliberately minimal. It is registered with scope "/mobile", which decides which PAGES it
 * controls (only /mobile, never the dashboard) — but every request a controlled page makes reaches
 * its fetch handler, wherever the URL points. So the handler acts on exactly two things and lets
 * everything else (the API under /cases/..., other scripts, images) fall through to the network
 * untouched:
 *   - navigations, answered with the app shell (/mobile), and
 *   - /js/safe-dom.js, the one script the shell cannot render without (#3414): the shell keeps its
 *     body hidden until that script runs, and its inline renderer needs the Trusted Types policies
 *     it creates. The page must never be shown without it — it is the sanitizer for case data.
 * Both are network-first with a cache fallback. Live case data is fetched by the page itself, which
 * keeps its own last-good copy in localStorage for offline glances — so the SW never caches
 * forensic evidence.
 */
const SHELL_CACHE = "dfir-mobile-shell-v2";
const SHELL_URL = "/mobile";
const SAFE_DOM_URL = "/js/safe-dom.js";

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE).then((cache) => cache.addAll([SHELL_URL, SAFE_DOM_URL])).then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== SHELL_CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Only a real, same-origin 200 may replace the offline shell (#2260). An error page would replace it
// with the error, and an expired session's 302 to /login is followed by fetch() into a 200 for the
// LOGIN page, which would then be served as the offline /mobile.
function isCacheableShell(res) {
  return res.ok && !res.redirected && res.type === "basic";
}

// Network-first (so a fresh copy is served when online, in step with the freshly served HTML),
// falling back to the cached copy under `key` when offline. Only a cacheable response is stored.
// The write is handed to waitUntil: respondWith settles with the response first, and the browser
// may stop the worker before an unguarded write lands, leaving the old copy for the next offline launch.
function networkFirst(event, key) {
  return fetch(event.request)
    .then((res) => {
      if (isCacheableShell(res)) {
        const copy = res.clone();
        const write = caches.open(SHELL_CACHE).then((cache) => cache.put(key, copy)).catch(() => {});
        if (typeof event.waitUntil === "function") event.waitUntil(write);
      }
      return res;
    })
    .catch(() => caches.match(key).then((cached) => cached || Response.error()));
}

// True only for a same-origin request for exactly /js/safe-dom.js (no query, no look-alikes).
function isSafeDomRequest(req) {
  try {
    const url = new URL(req.url, self.location.href);
    return url.origin === self.location.origin && url.pathname === SAFE_DOM_URL && url.search === "";
  } catch {
    return false;
  }
}

// Navigations get the app shell; safe-dom.js gets its own cached copy; anything else falls through
// to the network untouched.
self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  if (isSafeDomRequest(req)) {
    event.respondWith(networkFirst(event, SAFE_DOM_URL));
    return;
  }
  if (req.mode !== "navigate") return;
  event.respondWith(networkFirst(event, SHELL_URL));
});
