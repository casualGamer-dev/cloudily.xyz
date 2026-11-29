// cloudily CDN service worker core. The publisher's /cdn-sw.js is one line: importScripts("https://<our backend>/cdn/sw.js");
// It only touches requests the page's loader has said are in the signed manifest. A service worker has no WebRTC, so it asks the page for the bytes;
// if the page does not answer, the request goes to the publisher's server as if the CDN were not there.
const managed = new Map();    // clientId -> Set of "/path?query" the loader will serve for that page

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => {
  if (e.data && e.data.type === 'ready' && e.source) managed.set(e.source.id, new Set(e.data.paths));
});

self.addEventListener('fetch', (e) => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || r.headers.get('Range') || r.headers.get('X-Cdn-Bypass') || u.origin !== self.location.origin) return;
  const path = u.pathname + u.search;
  if (!managed.get(e.clientId)?.has(path)) return;
  e.respondWith((async () => {
    const client = await self.clients.get(e.clientId);
    if (!client) return fetch(r);
    const reply = await new Promise((resolve) => {
      const ch = new MessageChannel();
      const t = setTimeout(() => resolve(null), 15000);
      ch.port1.onmessage = (m) => { clearTimeout(t); resolve(m.data); };
      client.postMessage({ type: 'want', path }, [ch.port2]);
    });
    if (!reply || !reply.ok) return fetch(r, { headers: { 'X-Cdn-Bypass': '1' } });
    return new Response(reply.buf, { headers: { 'Content-Type': reply.type, 'X-Cdn-Source': reply.source } });
  })());
});
