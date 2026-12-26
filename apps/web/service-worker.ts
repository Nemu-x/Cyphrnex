import { createHash } from 'node:crypto';

/**
 * Generates the service worker. It only stores the static application files,
 * whose names contain a hash of their content. Requests to the API never touch
 * it, so neither encrypted data nor sessions can end up in a cache. The page
 * itself always comes from the server while that is reachable, so that updates
 * and security headers apply at once. A new version waits until no page uses the old
 * one: such a page may still need its files, for example the client core.
 */
export function serviceWorker(files: string[]): string {
  const paths = files.map((file) => `/${file}`).sort();
  const version = createHash('sha256').update(paths.join('\n')).digest('hex').slice(0, 16);
  return `const CACHE = 'cyphrnex-static-${version}';
const FILES = new Set(${JSON.stringify(paths)});

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(['/', ...FILES])));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((names) => Promise.all(names.filter((name) => name !== CACHE).map((name) => caches.delete(name))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (FILES.has(url.pathname)) {
    event.respondWith(caches.match(request).then((cached) => cached ?? fetch(request)));
  } else if (request.mode === 'navigate' && url.pathname === '/') {
    event.respondWith(fetch(request).catch(() => caches.match('/')));
  }
});
`;
}
