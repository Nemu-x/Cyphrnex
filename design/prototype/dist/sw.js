/* Explicit allowlist of public static demo assets only; never cache API or vault requests. */
const CACHE='cyphrnex-demo-shell-v2';
const ASSETS=['./','./index.html','./styles.css','./app.js','./mobile.js','./pwa.js','./manifest.webmanifest','./icon-192.png','./icon-512.png','./icon-maskable.png'];
const allowed=new Set(ASSETS.map(path=>new URL(path,self.registration.scope).href));
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key.startsWith('cyphrnex-demo-shell-')&&key!==CACHE).map(key=>caches.delete(key)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{
  const request=event.request;
  if(request.method!=='GET'||!allowed.has(request.url))return;
  event.respondWith(fetch(request).catch(()=>caches.open(CACHE).then(cache=>cache.match(request)).then(response=>response||Response.error())));
});
