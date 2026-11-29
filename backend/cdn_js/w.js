// cloudily CDN loader, added to a publisher's pages with <script async src=".../cdn/w.js" data-site="KEY">.
// It verifies the signed manifest, joins the site's room, and fetches each listed file from memory, another visitor, or the publisher's server, checking the
// sha256 against the manifest before anyone gets a byte. Peers are untrusted: the manifest signature is the only root of trust. Any failure leaves the site
// working exactly as it did without us (the service worker passes the request on).
// Visitors see a small widget (bottom left) that says what sharing means and switches it on or off. Default is on with that notice (like Arc);
// data-consent="opt-in" on the script tag starts it off until the visitor turns it on. Do Not Track and Global Privacy Control also start it off.
(() => {
  const script = document.currentScript;
  if (!script || !script.dataset.site || !window.isSecureContext || !('serviceWorker' in navigator) || !window.RTCPeerConnection) return;
  const KEY = script.dataset.site, API = new URL(script.src).origin, PUB = '__CDN_PUBKEY__';
  const CHUNK = 60000, PEER_WAIT = 7000;
  const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
  const unhex = (s) => Uint8Array.from(s.match(/../g).map((x) => parseInt(x, 16)));
  const sha = async (buf) => hex(await crypto.subtle.digest('SHA-256', buf));
  const have = new Map();          // sha256 -> ArrayBuffer (memory only; the next page load refills it from peers)
  const peers = new Map();         // id -> { pc, dc }
  const pending = new Map();       // request id -> { dc, chunks, resolve }
  const stats = { memory: 0, peer: 0, origin: 0, servedBytes: 0, peerBytes: 0, originBytes: 0 };
  const sent = { origin_bytes: 0, peer_bytes: 0, origin_files: 0, peer_files: 0 };
  let files = {}, ws, rid = 0;
  const store = { get: () => { try { return localStorage.getItem('cloudily-cdn'); } catch { return null; } }, set: (v) => { try { localStorage.setItem('cloudily-cdn', v); } catch {} } };
  const optedOut = navigator.globalPrivacyControl || navigator.doNotTrack === '1';
  let sharing = store.get() ? store.get() === 'on' : script.dataset.consent !== 'opt-in' && !optedOut;
  const emit = (msg) => window.dispatchEvent(new CustomEvent('cdn', { detail: { msg, stats: { ...stats }, peers: [...peers.values()].filter((p) => p.dc?.readyState === 'open').length } }));

  async function verifyManifest() {
    const r = await fetch(`${API}/cdn/m/${KEY}`);
    if (!r.ok) throw new Error(`no manifest (${r.status})`);
    const { manifest, sig } = await r.json();
    const key = await crypto.subtle.importKey('raw', unhex(PUB), { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify('Ed25519', key, Uint8Array.from(atob(sig), (c) => c.charCodeAt(0)), new TextEncoder().encode(manifest));
    if (!ok) throw new Error('manifest signature is not valid');
    const m = JSON.parse(manifest);
    if (m.site !== location.hostname) throw new Error('manifest is for another site');
    return m;
  }

  // ---- serving and asking over a data channel
  async function send(dc, bytes) {
    for (let o = 0; o < bytes.byteLength; o += CHUNK) {
      if (dc.bufferedAmount > 1 << 20) await new Promise((r) => { dc.bufferedAmountLowThreshold = 1 << 18; dc.onbufferedamountlow = r; });
      dc.send(bytes.slice(o, o + CHUNK));
    }
  }
  async function onMessage(id, dc, ev) {
    if (typeof ev.data !== 'string') {                        // a chunk of the answer we are waiting for: one request is open per channel
      const p = [...pending.values()].find((x) => x.dc === dc);
      if (p) p.chunks.push(ev.data);
      return;
    }
    const m = JSON.parse(ev.data);
    if (m.t === 'want') {
      const b = typeof m.h === 'string' && have.get(m.h);
      if (!b) return dc.send(JSON.stringify({ t: 'none', rid: m.rid }));
      dc.send(JSON.stringify({ t: 'have', rid: m.rid, size: b.byteLength }));
      await send(dc, b);
      dc.send(JSON.stringify({ t: 'end', rid: m.rid }));
      stats.servedBytes += b.byteLength; emit(`served ${b.byteLength} bytes to ${id}`);
    } else if (pending.has(m.rid)) {
      const p = pending.get(m.rid);
      if (m.t === 'none') p.resolve(null);
      if (m.t === 'end') p.resolve(new Blob(p.chunks).arrayBuffer());
    }
  }
  function ask(dc, h) {
    return new Promise((resolve) => {
      const r = ++rid, done = (v) => { clearTimeout(t); pending.delete(r); resolve(v); };
      const t = setTimeout(() => done(null), PEER_WAIT);
      pending.set(r, { dc, chunks: [], resolve: done });
      dc.send(JSON.stringify({ t: 'want', h, rid: r }));
    });
  }

  // ---- getting one file
  const inflight = new Map();
  function get(path) {
    const f = files[path];
    if (!f) return Promise.resolve(null);
    if (!inflight.has(path)) inflight.set(path, fetchFile(f, path).finally(() => inflight.delete(path)));
    return inflight.get(path);
  }
  async function fetchFile(f, path) {
    if (have.has(f.sha256)) { stats.memory++; return { buf: have.get(f.sha256), source: 'memory' }; }
    for (const [id, p] of [...peers].sort(() => Math.random() - 0.5)) {
      if (p.dc?.readyState !== 'open') continue;
      const buf = await ask(p.dc, f.sha256);
      if (buf && await sha(buf) === f.sha256) { have.set(f.sha256, buf); stats.peer++; stats.peerBytes += buf.byteLength; return { buf, source: `peer ${id}` }; }
      if (buf) emit(`peer ${id} sent bytes that do not match the manifest: ignored`);
    }
    const buf = await (await fetch(path, { headers: { 'X-Cdn-Bypass': '1' }, cache: 'no-store' })).arrayBuffer();
    if (await sha(buf) !== f.sha256) return { buf, source: 'origin (changed since the manifest)', unlisted: true };   // the site was updated: serve it, never pass it on
    have.set(f.sha256, buf); stats.origin++; stats.originBytes += buf.byteLength;
    return { buf, source: 'origin' };
  }

  // ---- peers
  function link(id, initiator) {
    if (peers.has(id)) return peers.get(id);
    const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });   // ponytail: STUN shows the visitor's address to Google; self-host coturn later
    const p = { pc, dc: null };
    peers.set(id, p);
    const wire = (dc) => { p.dc = dc; dc.binaryType = 'arraybuffer'; dc.onopen = () => emit(`connected to ${id}`); dc.onclose = () => { peers.delete(id); emit(`${id} left`); }; dc.onmessage = (ev) => onMessage(id, dc, ev); };
    pc.onicecandidate = (e) => e.candidate && ws?.send(JSON.stringify({ to: id, data: { ice: e.candidate } }));
    if (initiator) {
      wire(pc.createDataChannel('cdn'));
      pc.createOffer().then((o) => pc.setLocalDescription(o)).then(() => ws?.send(JSON.stringify({ to: id, data: { sdp: pc.localDescription } })));
    } else pc.ondatachannel = (e) => wire(e.channel);
    return p;
  }
  async function onSignal(from, data) {
    const { pc } = link(from, false);
    if (data.sdp) {
      await pc.setRemoteDescription(data.sdp);
      if (data.sdp.type === 'offer') { await pc.setLocalDescription(await pc.createAnswer()); ws?.send(JSON.stringify({ to: from, data: { sdp: pc.localDescription } })); }
    } else if (data.ice) await pc.addIceCandidate(data.ice).catch(() => {});
  }

  // ---- what we saved, reported to the publisher's dashboard
  function report() {
    const now = { origin_bytes: stats.originBytes, peer_bytes: stats.peerBytes, origin_files: stats.origin, peer_files: stats.peer };
    const d = Object.fromEntries(Object.keys(now).map((k) => [k, now[k] - sent[k]]));
    if (!Object.values(d).some(Boolean)) return;
    Object.assign(sent, now);
    navigator.sendBeacon(`${API}/cdn/stat?key=${KEY}`, JSON.stringify(d));
  }

  // ---- sharing on or off: off means no signalling connection and no direct connections, so no other visitor ever sees this visitor's address
  function connect() {
    if (ws) return;
    const sock = ws = new WebSocket(`${API.replace(/^http/, 'ws')}/cdn/signal?key=${KEY}`);
    sock.onclose = () => { if (ws === sock) ws = null; };
    sock.onmessage = (ev) => {
      const s = JSON.parse(ev.data);
      if (s.t === 'hello') { s.peers.forEach((id) => link(id, true)); emit(`joined with ${s.peers.length} other visitor(s)`); }
      else if (s.t === 'signal') onSignal(s.from, s.data);
      else if (s.t === 'leave') { peers.get(s.id)?.pc.close(); peers.delete(s.id); emit(`${s.id} left`); }
    };
  }
  function disconnect() {
    const sock = ws; ws = null; sock?.close();
    peers.forEach((p) => p.pc.close()); peers.clear();
  }

  // ---- the widget: one small button, a panel with the plain facts and a switch
  function widget() {
    const mount = () => {
      const host = document.createElement('div');
      host.style.cssText = 'all:initial;position:fixed;left:14px;bottom:14px;z-index:2147483647';
      const root = host.attachShadow({ mode: 'closed' });
      root.innerHTML = `<style>
        *{box-sizing:border-box;font:13px/1.45 system-ui,sans-serif}
        button.i{width:36px;height:36px;border-radius:50%;border:1px solid #ffffff33;background:#14181fe6;color:#e6e9ef;cursor:pointer;display:grid;place-items:center;position:relative;padding:0}
        button.i:focus-visible,.s:focus-visible{outline:2px solid #6aa7ff;outline-offset:2px}
        .d{position:absolute;right:1px;top:1px;width:9px;height:9px;border-radius:50%;background:#7b8494;border:1.5px solid #14181f}
        .on .d{background:#3ecf8e}
        .p{position:absolute;left:0;bottom:46px;width:min(300px,calc(100vw - 28px));padding:14px;border-radius:12px;background:#14181f;color:#e6e9ef;border:1px solid #ffffff26;box-shadow:0 8px 28px #0006}
        .p[hidden]{display:none}
        b{display:block;margin-bottom:6px;font-size:14px}
        p{margin:0 0 8px;color:#b8bfcc}
        .r{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:10px}
        .s{width:40px;height:22px;border-radius:11px;border:0;background:#4a5262;position:relative;cursor:pointer;padding:0}
        .s::after{content:"";position:absolute;top:3px;left:3px;width:16px;height:16px;border-radius:50%;background:#fff;transition:left .15s}
        .on .s{background:#3ecf8e}.on .s::after{left:21px}
        small{color:#8a93a3}
      </style>
      <div class="${sharing ? 'on' : ''}" id="w">
        <div class="p" id="p" role="dialog" aria-label="Faster loading" hidden>
          <b>Faster loading</b>
          <p>This site can load its files from other visitors' browsers instead of only from its own server. Every file is checked against a signed list before it is used.</p>
          <p>While this is on, your IP address is visible to the other visitors on this site, and your browser may send them files it already downloaded.</p>
          <div class="r"><span id="t"></span><button class="s" id="s" role="switch" aria-label="Share files with other visitors"></button></div>
          <p style="margin:10px 0 0"><small>Your choice is saved in this browser. Powered by Cloudily.</small></p>
        </div>
        <button class="i" id="b" aria-label="Faster loading: sharing settings" aria-expanded="false">
          <svg width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="4" cy="9" r="2"/><circle cx="14" cy="4" r="2"/><circle cx="14" cy="14" r="2"/><path d="M6 8l6-3M6 10l6 3"/></svg><span class="d"></span>
        </button>
      </div>`;
      const $ = (id) => root.getElementById(id), w = $('w'), pnl = $('p'), sw = $('s'), btn = $('b');
      const paint = () => { w.classList.toggle('on', sharing); sw.setAttribute('aria-checked', sharing); $('t').textContent = sharing ? 'Sharing is on' : 'Sharing is off'; };
      const open = (v) => { pnl.hidden = !v; btn.setAttribute('aria-expanded', v); };
      btn.onclick = () => open(pnl.hidden);
      sw.onclick = () => { sharing = !sharing; store.set(sharing ? 'on' : 'off'); sharing ? connect() : disconnect(); paint(); emit(`sharing ${sharing ? 'on' : 'off'}`); };
      host.addEventListener('keydown', (e) => { if (e.key === 'Escape') { open(false); btn.focus(); } });
      document.addEventListener('click', (e) => { if (!e.composedPath().includes(host)) open(false); });
      paint(); document.body.append(host);
    };
    document.body ? mount() : addEventListener('DOMContentLoaded', mount);
  }

  async function boot() {
    const m = await verifyManifest();
    files = m.files;
    if (sharing) connect();
    widget();
    navigator.serviceWorker.addEventListener('message', async (e) => {
      if (e.data?.type !== 'want') return;
      try {
        const r = await get(e.data.path);
        e.ports[0].postMessage(r ? { ok: true, buf: r.buf, type: files[e.data.path].type, source: r.source } : { ok: false });
        emit(`${e.data.path} from ${r?.source}`);
      } catch (err) { emit(String(err)); e.ports[0].postMessage({ ok: false }); }
    });
    await navigator.serviceWorker.register(`/cdn-sw.js?key=${KEY}`);   // the one file the publisher hosts at their site root
    const reg = await navigator.serviceWorker.ready;
    const tell = () => (navigator.serviceWorker.controller || reg.active)?.postMessage({ type: 'ready', paths: Object.keys(files) });
    tell(); setInterval(tell, 15000); navigator.serviceWorker.addEventListener('controllerchange', tell);   // a stopped worker forgets; remind it
    setInterval(report, 20000); addEventListener('pagehide', report);
    emit(`manifest verified: ${Object.keys(files).length} files`);
  }
  window.cdn = { ready: boot() };
  window.cdn.ready.catch((e) => emit(`CDN off: ${e.message}`));
})();
