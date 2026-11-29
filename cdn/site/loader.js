// Page side of the CDN: verifies the signed manifest, joins the site's room, and fetches each file from memory, a peer, or the origin,
// checking its sha256 against the manifest before anyone gets a byte. Peers are untrusted; the manifest signature is the only root of trust.
(() => {
  const CHUNK = 60000, PEER_WAIT = 7000; // 60 KB: well under the 256 KB data-channel message limit
  const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
  const unhex = (s) => Uint8Array.from(s.match(/../g).map((x) => parseInt(x, 16)));
  const sha = async (buf) => hex(await crypto.subtle.digest('SHA-256', buf));
  const have = new Map();          // sha256 -> ArrayBuffer (memory only; a reload refills it from peers)
  const peers = new Map();         // id -> { pc, dc }
  const pending = new Map();       // request id -> { dc, chunks, resolve }
  const stats = { memory: 0, peer: 0, origin: 0, servedBytes: 0, peerBytes: 0, originBytes: 0 };
  let files = {}, ws, me, rid = 0;
  const emit = (msg) => window.dispatchEvent(new CustomEvent('cdn', { detail: { msg, stats: { ...stats }, peers: [...peers.values()].filter((p) => p.dc?.readyState === 'open').length } }));

  async function verifyManifest() {
    const [buf, sig] = await Promise.all([fetch('/manifest.json').then((r) => r.arrayBuffer()), fetch('/manifest.sig').then((r) => r.text())]);
    const key = await crypto.subtle.importKey('raw', unhex(window.CDN_KEY), { name: 'Ed25519' }, false, ['verify']);
    const ok = await crypto.subtle.verify('Ed25519', key, Uint8Array.from(atob(sig.trim()), (c) => c.charCodeAt(0)), buf);
    if (!ok) throw new Error('manifest signature is not valid: CDN disabled');
    return JSON.parse(new TextDecoder().decode(buf));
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
      const b = have.get(m.h);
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
    if (await sha(buf) !== f.sha256) throw new Error('origin bytes do not match the manifest');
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
    pc.onicecandidate = (e) => e.candidate && ws.send(JSON.stringify({ to: id, data: { ice: e.candidate } }));
    if (initiator) {
      wire(pc.createDataChannel('cdn'));
      pc.createOffer().then((o) => pc.setLocalDescription(o)).then(() => ws.send(JSON.stringify({ to: id, data: { sdp: pc.localDescription } })));
    } else pc.ondatachannel = (e) => wire(e.channel);
    return p;
  }
  async function onSignal(from, data) {
    const { pc } = link(from, false);
    if (data.sdp) {
      await pc.setRemoteDescription(data.sdp);
      if (data.sdp.type === 'offer') { await pc.setLocalDescription(await pc.createAnswer()); ws.send(JSON.stringify({ to: from, data: { sdp: pc.localDescription } })); }
    } else if (data.ice) await pc.addIceCandidate(data.ice).catch(() => {});
  }

  async function boot() {
    const m = await verifyManifest();
    files = m.files;
    ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/signal?room=${m.site}`);
    ws.onmessage = (ev) => {
      const s = JSON.parse(ev.data);
      if (s.t === 'hello') { me = s.id; s.peers.forEach((id) => link(id, true)); emit(`joined as ${me} with ${s.peers.length} other visitor(s)`); }
      else if (s.t === 'signal') onSignal(s.from, s.data);
      else if (s.t === 'leave') { peers.get(s.id)?.pc.close(); peers.delete(s.id); emit(`${s.id} left`); }
    };
    navigator.serviceWorker.addEventListener('message', async (e) => {
      if (e.data?.type !== 'want') return;
      try {
        const r = await get(e.data.path);
        e.ports[0].postMessage(r ? { ok: true, buf: r.buf, type: files[e.data.path].type, source: r.source } : { ok: false });
        emit(`${e.data.path} from ${r?.source}`);
      } catch (err) { emit(String(err)); e.ports[0].postMessage({ ok: false }); }
    });
    await navigator.serviceWorker.register('/sw.js');
    await navigator.serviceWorker.ready;
    emit(`manifest verified: ${Object.keys(files).length} files`);
  }
  window.cdn = { ready: boot() };
  window.cdn.ready.catch((e) => emit(`CDN off: ${e.message}`));
})();
