"""Local end-to-end demo of the peer CDN: the real backend (port 9000) plus a pretend publisher site (port 9200, domain "localhost").
    python tests/live/cdn_demo.py     then open http://localhost:9200 in TWO tabs and press the buttons.
Only the indexer's network fetch is replaced (it normally accepts public https sites only): it reads the pretend site's files from disk. Everything else is production code."""
import hashlib
import os
import random
import sys
import tempfile
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = Path(tempfile.mkdtemp())
os.environ.update(CLOUDILY_ENV="dev", DATABASE_URL="sqlite:///:memory:", CHAIN_MIRROR="0", FUND_VIA_FRIENDBOT="0", PUBLIC_URL="http://localhost:9000",
                  STORAGE_DIR=tempfile.mkdtemp(), RATE_LIMITS="0", PRIVY_APP_ID="")
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402

from backend.app import app  # noqa: E402  (first: it imports the cdn module itself)
from backend import cdn, db  # noqa: E402
from backend.db import CdnSite, Tenant  # noqa: E402

r = random.Random(3)
(SITE / "big.jpg").write_bytes(r.randbytes(400_000))
(SITE / "app.js").write_bytes(r.randbytes(60_000))
(SITE / "cdn-sw.js").write_text('importScripts("http://localhost:9000/cdn/sw.js");\n')
(SITE / "index.html").write_text("""<!doctype html><meta charset="utf-8"><title>pretend publisher</title>
<style>body{font:14px system-ui;max-width:720px;margin:2rem auto;background:#0f1722;color:#dfe8f2}button{margin:0 .5rem .5rem 0;padding:.5rem .9rem}pre{background:#0a111a;padding:1rem;min-height:10rem;white-space:pre-wrap}</style>
<h1>Pretend publisher site</h1><p>Static files: /big.jpg (400 KB) and /app.js (60 KB). This page only adds the CDN script tag.</p>
<button id="a">Fetch /big.jpg</button><button id="b">Fetch /app.js</button><pre id="log"></pre>
<script async src="http://localhost:9000/cdn/w.js" data-site="demo-key"></script>
<script>
const log = document.getElementById('log');
addEventListener('cdn', (e) => { log.textContent += e.detail.msg + '  [peers ' + e.detail.peers + ']\\n'; });
const go = async (p) => { const r = await fetch(p); const n = (await r.arrayBuffer()).byteLength; log.textContent += p + ': ' + n + ' bytes, source ' + (r.headers.get('X-Cdn-Source') || 'direct from the site') + '\\n'; };
a.onclick = () => go('/big.jpg'); b.onclick = () => go('/app.js');
</script>""")
cdn.fetch = lambda url, cap: ((SITE / ("index.html" if url == "https://localhost/" else url.split("https://localhost/")[1])).read_bytes(),
                              "text/html" if url == "https://localhost/" else "application/octet-stream")
(SITE / "index.html").write_text((SITE / "index.html").read_text().replace("<h1>", '<img src="/big.jpg" hidden><script src="/app.js"></script><h1>', 1))


def seed():
    while db._Session is None:
        time.sleep(0.2)
    with db._Session() as s:
        t = Tenant(name="demo")
        s.add(t); s.flush()
        s.add(CdnSite(tenant_id=t.id, domain="localhost", key="demo-key"))
        s.commit()
    print("ready: open http://localhost:9200 in two tabs", flush=True)
    last = None
    while True:                                          # print what visitors reported, so the saving is visible without the dashboard
        time.sleep(5)
        with db._Session() as s:
            x = s.query(CdnSite).first()
            now = (x.origin_bytes, x.peer_bytes, x.origin_files, x.peer_files)
        if now != last:
            print(f"reported by visitors: origin {now[0]} bytes / {now[2]} files, peers {now[1]} bytes / {now[3]} files", flush=True)
            last = now


threading.Thread(target=seed, daemon=True).start()
pub = ThreadingHTTPServer(("127.0.0.1", 9200), partial(SimpleHTTPRequestHandler, directory=str(SITE)))
threading.Thread(target=pub.serve_forever, daemon=True).start()
uvicorn.run(app, host="127.0.0.1", port=9000, log_level="warning")
