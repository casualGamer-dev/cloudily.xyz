// Intercepts requests for files in the signed manifest and asks the page for them (a service worker cannot use WebRTC; the page can).
// If the page does not answer in time, the request goes to the origin as if the CDN were not there.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('fetch', (e) => {
  const path = new URL(e.request.url).pathname;
  if (e.request.method !== 'GET' || !path.startsWith('/assets/') || e.request.headers.get('X-Cdn-Bypass')) return;
  e.respondWith((async () => {
    const client = await self.clients.get(e.clientId);
    if (!client) return fetch(e.request);
    const reply = await new Promise((resolve) => {
      const ch = new MessageChannel();
      const t = setTimeout(() => resolve(null), 15000);
      ch.port1.onmessage = (m) => { clearTimeout(t); resolve(m.data); };
      client.postMessage({ type: 'want', path }, [ch.port2]);
    });
    if (!reply || !reply.ok) return fetch(e.request, { headers: { 'X-Cdn-Bypass': '1' } });
    return new Response(reply.buf, { headers: { 'Content-Type': reply.type, 'X-Cdn-Source': reply.source } });
  })());
});
