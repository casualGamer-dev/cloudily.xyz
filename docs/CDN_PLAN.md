# Opt-in CDN role (idea written 2026-11-24; browser prototype built 2026-11-28)

An optional role for nodes: serve public static files for publishers who sign up, and let visitors' browsers share files with each other. It is a second product next to the DDoS protection. It does not change the security agent, and it stays off unless the node owner turns it on.

## Rules it must keep
- Off by default, per node. Separate process from the firewall agent, so a CDN fault cannot affect protection.
- Content-addressed and signed: only files listed in a publisher's signed manifest are served, identified by hash. No open proxy, no dynamic pages, no logins.
- Owner sets bandwidth and disk caps and has a kill switch. Nodes that do not opt in keep the outbound-only promise unchanged.
- Visitors never receive an unverified byte: every file is hash-checked and falls back to the origin.

## Getting the script into a publisher's pages (no hand-edited script tags)
No packet rewriting: HTTPS is encrypted on the wire, rewriting is brittle and would look like an attack to browsers (CSP, SRI). Rewriting happens at the web server, with the owner's approval.

1. **Now: nginx.** The agent proposes an nginx snippet (`sub_filter` that adds the loader script before `</head>`), shown as a proposal in approve mode like firewall rules. Applying and removing it is one action, with a config test (`nginx -t`) before reload and automatic rollback if the test fails. Details to settle: compressed responses (`proxy_set_header Accept-Encoding ""` or the gunzip module), pages that already send a strict CSP, and sites behind another proxy.
2. **Later: Apache and other web servers** (Apache `mod_substitute` or `mod_ext_filter`, Caddy, Traefik, IIS), the same proposal and rollback flow.
3. **Later: CMS plugin (WordPress) and Cloudflare Worker** for sites we cannot reach through the server.
4. **Fallback:** a plain script tag.

## Browser side (WebRTC)
- Loader registers a service worker that intercepts static file requests.
- The platform's signalling server tells the browser which other visitors on the same site hold a file; transfer runs over a WebRTC data channel; hash checked against the signed manifest; origin on failure.
- Known limits: peers exist only when visitors overlap in time (small sites gain little), WebRTC exposes visitor IPs to each other (consent and privacy notice needed), battery and bandwidth use on phones, ad blockers, HTTPS only.
- Option that avoids most of these: use the loader only to point visitors at the nearest node rather than at other visitors.

## Phases
1. Research: how Arc, Peer5, Streamroot, Cloudflare and IPFS gateways handled delivery proofs and abuse (add to the research list).
2. Prototype on our own nodes only: manifest, hash-checked cache, bandwidth cap, nginx snippet proposal.
3. Open to volunteer nodes for public static files, with publisher vetting and takedown.
4. Payments on Stellar: publishers pay, node owners earn for verified bytes served (needs signed delivery receipts or platform spot checks).

## Open problems
Proof of delivery (a node can claim bytes it did not serve), abuse and legal responsibility for hosted content, cold start (too few nodes in the right places), and whether to drop the outbound-only rule for nodes that join.

## Hackathon scope
Not needed. At most a design slide, or a small demo of phase 2 on our own nodes.

## Prototype status (2026-11-28): browser side only, in `cdn/`
Built and tested in two Chrome tabs on localhost: `sign_manifest.py` (ed25519-signed manifest of file hashes), `signal_server.py` (static site + WebRTC signalling rooms, cap 8),
`site/loader.js` (verifies the manifest signature with WebCrypto, mesh of data channels, memory -> peer -> origin with a sha256 check on every file), `site/sw.js`
(intercepts `/assets/*` and asks the page, because a service worker has no WebRTC; falls back to the origin), `site/index.html` (demo page with counters), `test_manifest.py`.
Result: tab 2 got a 200 KB file from tab 1 over WebRTC, hash-checked; a 3 MB file crossed in 2.1 s on localhost (60 KB chunks; 3.6 s with 16 KB; the sending tab was in the background, so a visible tab is probably faster).
Run: `python cdn/sign_manifest.py && python cdn/signal_server.py`, open http://localhost:9100 in two tabs and press the buttons.
Not built: node CDN process, nginx snippet, dashboard page, publisher sign-up, payments, integration into `backend/` (signalling is a separate app for now).
Known gaps: transfer is modest (about 1.4 MB/s between two tabs on localhost, not measured across a network); STUN is Google's (leaks visitor IPs; self-host coturn); full mesh only (a tracker that hands out neighbours is the fix);
no persistence (memory only; a reload refills from peers); peers stay connected while the tab is open, so a site with one visitor gains nothing.

## Arc-style version built (2026-11-28): backend + dashboard
The publisher adds one script tag and hosts one file; their visitors' browsers are the peers. No node is involved.
- `backend/cdn.py`: site registry (`POST/GET/DELETE /v1/cdn/sites`, tenant-scoped, max 10 per tenant), the indexer (fetches the site's home page, hashes same-site static files of 10 KB to 5 MB, public https addresses only, signs the list with a backend ed25519 key kept in the storage folder), `GET /cdn/m/{key}` (signed manifest, cached 10 minutes, last good copy kept if the site is down), `GET /cdn/w.js` and `/cdn/sw.js` (hosted loader and worker core, revalidated with an ETag), `POST /cdn/stat` (bytes from origin versus peers, reported by visitors), `WS /cdn/signal` (one room per site, only the site's own pages may join, cap 8).
- `backend/cdn_js/w.js` (loader: verifies the signature, checks the manifest is for this hostname, memory -> peer -> origin with a sha256 check, falls back to the site on any failure), `backend/cdn_js/sw.js` (intercepts only files the loader announced; a service worker has no WebRTC so it asks the page).
- Dashboard `/cdn` ("Peer CDN"): add a domain, copy the script tag and the one-line `cdn-sw.js`, see the share of bytes that came from visitors.
- Tests: `tests/test_cdn.py` (6, offline). Live check: `python tests/live/cdn_demo.py`, then open http://localhost:9200 in two tabs (2026-11-28: second tab got a 400 KB file from the first, hash-checked; the backend showed 400000 bytes from peers).
- Publisher steps: (1) paste the script tag in the page head, (2) save `importScripts("<backend>/cdn/sw.js");` as `/cdn-sw.js` at the site root (browsers only accept a worker from the site's own domain).
Known limits: the first page load's own images and scripts come straight from the site (the loader is not ready yet), peers help from later requests and later pages; domain ownership is not verified; the indexer only looks at the home page; DNS rebinding could slip past the address check (it only ever returns hashes); STUN is Google's; full mesh only; small sites with one visitor gain nothing; visitors' addresses are visible to each other over WebRTC (a consent notice is needed before real use).
nginx include: the dashboard page shows a ready-made snippet per site (sub_filter adds the script tag, a `location = /cdn-sw.js` serves the worker file, so the owner hosts nothing). NOT yet run against a real nginx: run `nginx -t` and a curl before relying on it.
Not built: applying it automatically (the agent is sandboxed from /etc/nginx), Apache and other servers, payments, per-page indexing, a tracker for large rooms.

## Decision (2026-11-28): browser CDN only
No node CDN process: nodes stay outbound-only and host nothing for others. Phases 3 and 4 above (volunteer nodes, payments, delivery proofs) are dropped for now. Work continues on the browser version only, in this order: domain ownership check, real-nginx test of the snippet, self-hosted STUN plus a visitor consent notice, indexing beyond the home page, a tracker for rooms over 8.

## nginx autodetect and install (built 2026-11-28, not yet run on a real nginx)
- The agent (unprivileged) reads `/etc/nginx` and reports `web` in its status: nginx present, the `server_name` domains, which sites are installed, the last result. The dashboard's Accelerator page lists nodes whose nginx serves a site's domain with Install / Remove buttons.
- A click creates a signed command (`nginx_apply` / `nginx_remove`, params `{key, domain}`; the backend checks the site is yours and the node reported nginx and the helper). The agent drops `/var/lib/cloudily/nginx/request`; `cloudily-nginx.path` starts the root helper `packaging/nginx-apply.sh`, which validates again, writes `snippets/cloudily-cdn-<key>.conf`, adds one `include` after the matching `server_name` line (symlinks edited in place), runs `nginx -t` and reloads, and restores everything if either fails.
- The agent gets no new rights: the helper only accepts {apply|remove, key, domain}, builds the config text itself and takes the backend address from root-owned `/etc/cloudily/agent.env`.
- Installed by `install.sh` only where nginx exists, so existing nodes need the install command run once more (the dashboard says so). Tests: `tests/test_nginx_helper.py` (fake nginx), `tests/test_cdn.py`, `agent-rs/src/nginx.rs`.
- Limits: standard `/etc/nginx` layout; `server_name` must be on its own statement; a `location` with its own `proxy_set_header` drops the `Accept-Encoding` override, so a gzipping upstream will not be rewritten; needs `ngx_http_sub_module` (nginx -t fails and rolls back if it is missing). Apache and others are still not covered.

## Plan: tracker with BGP-style route selection (planned 2026-11-28, not built)
Goal: remove the full-mesh room cap of 8. The signalling server becomes a route server: peers announce what they hold, the server hands each requester a few ranked candidates, and peers connect only to those.

**Messages** (extend `WS /cdn/signal` in `backend/cdn.py`)
- `have {hashes[]}`: sent after a peer verifies a file. Only hashes in the site's signed manifest are accepted; others are dropped. Withdrawn on tab close, eviction, or TTL (5 min, refreshed by heartbeat). Cap announcements per peer.
- `want {hash}`: server replies with up to 3 candidates, best first. None left means origin (the default route).
- `result {peer, ok|hash_fail|timeout}`: sent by the requester after each attempt. This is the trust signal.

**Ranking** (like local-pref, first rule wins ties): recent success rate, then same country/ASN (looked up server-side from the IP; never shown to peers), then lower reported RTT, then fewer active uploads. A peer with repeated `hash_fail` is ignored for a while (strikes decay).

**Steps**
1. Server: per-site index of `have`, `want` ranking and `result` scoring replace the room broadcast. Offline test in `tests/test_cdn.py` (ranking, withdraw on TTL, rejects hashes not in the manifest, strike ignore).
2. `backend/cdn_js/w.js`: announce after verify, ask for candidates on a miss, connect on demand, report results. Origin fallback stays unchanged.
3. Live check: 3+ tabs through `tests/live/cdn_demo.py`, confirm a room above 8 works and the dashboard peer share still counts.
4. Later: region/ASN ranking inputs, strike tuning.

**Deliberately skipped:** AS_PATH and loop prevention (transfers are single hop and hash-checked), BGP sessions, a DHT (the backend is central, a tracker is enough).

**Undecided: nodes as super-peers.** Rust agent nodes (always on, good bandwidth) would rank first, via a separate opt-in process with `webrtc-rs`, bandwidth caps and a kill switch. This reverses the 2026-11-28 "browser CDN only" decision, so nothing here depends on it; the tracker works with browsers alone. Decide before step 4.
