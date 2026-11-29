"""Browser-to-browser CDN backend: site registry (tenant-scoped), signed manifest from an indexed site, stats beacon, signalling rooms, indexer safety. Offline."""
import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from starlette.websockets import WebSocketDisconnect

from test_backend import client, hdr  # noqa: F401  (the module's env setup and fixtures)
from backend import cdn

BIG, SMALL = b"b" * 50_000, b"s" * 100
PAGE = b'<img src="/img/hero.png"><script src="/app.js?v=3"></script><img src="/tiny.gif"><img src="https://other.example/x.png"><link rel="stylesheet" href="/site.css">'


@pytest.fixture
def site_fetch(monkeypatch):
    calls = []
    files = {"https://shop.example.com/": (PAGE, "text/html"), "https://shop.example.com/img/hero.png": (BIG, "image/png"),
             "https://shop.example.com/app.js?v=3": (BIG + b"x", "text/javascript"), "https://shop.example.com/tiny.gif": (SMALL, "image/gif")}
    monkeypatch.setattr(cdn, "fetch", lambda url, cap: (calls.append(url), files.get(url))[1])
    cdn._cache.clear()
    return calls


def add(client, user, domain="shop.example.com"):
    return client.post("/v1/cdn/sites", headers=hdr(user), json={"domain": domain})


def test_sites_are_validated_unique_and_tenant_scoped(client):
    r = add(client, "cdn-a", "https://Shop.Example.com/page")
    assert r.status_code == 200 and r.json()["domain"] == "shop.example.com"
    site = r.json()
    assert site["snippet"].endswith(f'data-site="{site["key"]}"></script>') and "cdn/sw.js" in site["sw_file"]
    assert "sub_filter '</head>'" in site["nginx"] and f'data-site="{site["key"]}"' in site["nginx"] and "location = /cdn-sw.js" in site["nginx"]
    assert add(client, "cdn-a", "localhost").status_code == 422 and add(client, "cdn-a", "10.0.0.1").status_code == 422
    assert add(client, "cdn-b").status_code == 409                                            # taken by another tenant
    assert client.get("/v1/cdn/sites", headers=hdr("cdn-b")).json() == []
    assert client.delete(f"/v1/cdn/sites/{site['id']}", headers=hdr("cdn-b")).status_code == 404
    assert client.delete(f"/v1/cdn/sites/{site['id']}", headers=hdr("cdn-a")).status_code == 200
    assert client.get(f"/cdn/m/{site['key']}").status_code == 404


def test_manifest_is_signed_lists_only_big_same_site_files_and_is_cached(client, site_fetch):
    site = add(client, "cdn-m").json()
    r = client.get(f"/cdn/m/{site['key']}")
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == "*"
    body = r.json()
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(client.get("/cdn/w.js").text.split("const KEY")[1].split("PUB = '")[1].split("'")[0]))
    pub.verify(base64.b64decode(body["sig"]), body["manifest"].encode())                      # what the browser checks
    m = json.loads(body["manifest"])
    assert m["site"] == "shop.example.com"
    assert set(m["files"]) == {"/img/hero.png", "/app.js?v=3"}                               # not the 100-byte gif, the other host, or the missing css
    assert m["files"]["/img/hero.png"] == {"sha256": hashlib.sha256(BIG).hexdigest(), "size": len(BIG), "type": "image/png"}
    n = len(site_fetch)
    client.get(f"/cdn/m/{site['key']}")
    assert len(site_fetch) == n                                                                # served from the cache, the site is not hit again


def test_scripts_are_revalidated_with_an_etag(client):
    r = client.get("/cdn/w.js")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-cache" and "access-control-allow-origin" in r.headers
    assert client.get("/cdn/w.js", headers={"if-none-match": r.headers["etag"]}).status_code == 304
    assert client.get("/cdn/sw.js").status_code == 200
    assert "attachShadow" in r.text and "dataset.consent" in r.text   # the visitor widget ships with the loader


def test_unreachable_site_gives_502_and_stats_are_added(client, monkeypatch):
    site = add(client, "cdn-s", "down.example.com").json()
    monkeypatch.setattr(cdn, "fetch", lambda url, cap: None)
    cdn._cache.clear()
    assert client.get(f"/cdn/m/{site['key']}").status_code == 502
    url = f"/cdn/stat?key={site['key']}"
    assert client.post(url, content=json.dumps({"origin_bytes": 1000, "peer_bytes": 3000, "peer_files": 2})).status_code == 204
    assert client.post(url, content=json.dumps({"peer_bytes": 500})).status_code == 204
    assert client.post(url, content="not json").status_code == 400
    assert client.post(url, content=json.dumps({"peer_bytes": 10**12})).status_code == 400   # a lying visitor cannot add terabytes in one report
    assert client.post("/cdn/stat?key=nope", content="{}").status_code == 404
    s = client.get("/v1/cdn/sites", headers=hdr("cdn-s")).json()[0]
    assert (s["origin_bytes"], s["peer_bytes"], s["peer_files"]) == (1000, 3500, 2)


def test_signalling_room_only_for_the_sites_own_pages_and_relays(client):
    key = add(client, "cdn-w", "room.example.com").json()["key"]
    ok = {"origin": "https://room.example.com"}
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/cdn/signal?key={key}", headers={"origin": "https://evil.example"}):
            pass
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/cdn/signal?key=wrong", headers=ok):
            pass
    with client.websocket_connect(f"/cdn/signal?key={key}", headers=ok) as a:
        ha = a.receive_json()
        assert ha["t"] == "hello" and ha["peers"] == []
        with client.websocket_connect(f"/cdn/signal?key={key}", headers=ok) as b:
            hb = b.receive_json()
            assert hb["peers"] == [ha["id"]]
            b.send_json({"to": ha["id"], "data": {"sdp": "offer"}})
            assert a.receive_json() == {"t": "signal", "from": hb["id"], "data": {"sdp": "offer"}}
        assert a.receive_json() == {"t": "leave", "id": hb["id"]}


def test_indexer_refuses_non_public_addresses():
    assert not cdn._public("127.0.0.1") and not cdn._public("localhost") and not cdn._public("10.1.2.3") and not cdn._public("169.254.169.254")
    assert cdn.fetch("http://example.com/", 10) is None and cdn.fetch("https://127.0.0.1/", 10) is None


def test_install_on_nginx_command_is_scoped_to_your_site_and_a_node_that_reported_nginx(client):
    from test_backend import enroll, nh
    site = add(client, "ng-a", "blog.example.com").json()
    _, node = enroll(client, "ng-a", "web1")
    nid, key = node["node_id"], site["key"]
    cmd = lambda kind, **p: client.post(f"/v1/nodes/{nid}/commands", json={"kind": kind, "params": p}, headers=hdr("ng-a")).status_code
    assert cmd("nginx_apply", key=key, domain="blog.example.com") == 409                   # no nginx reported yet
    web = {"installed": True, "helper": True, "sites": ["blog.example.com"], "managed": [], "result": None}
    client.post("/v1/telemetry", json={"status": {"web": web}, "events": []}, headers=nh(node))
    assert cmd("nginx_apply", key=key, domain="blog.example.com") == 200
    assert cmd("nginx_remove", key=key, domain="blog.example.com") == 200
    assert cmd("nginx_apply", key=key, domain="blog.example.com", extra="x") == 422        # nothing but {key, domain}
    assert cmd("nginx_apply", key=key, domain="www.example.com") == 404                    # the key and domain must be one registered site
    client.post("/v1/telemetry", json={"status": {"web": {**web, "sites": ["other.org"]}}, "events": []}, headers=nh(node))
    assert cmd("nginx_apply", key=key, domain="blog.example.com") == 409                   # this nginx does not serve the domain
    client.post("/v1/telemetry", json={"status": {"web": {**web, "sub_filter": False}}, "events": []}, headers=nh(node))
    assert cmd("nginx_apply", key=key, domain="blog.example.com") == 409                   # built without sub_filter (nginx-light)
    client.post("/v1/telemetry", json={"status": {"web": {**web, "sites": ["other.org"]}}, "events": []}, headers=nh(node))
    assert cmd("nginx_remove", key=key, domain="blog.example.com") == 200                  # but a leftover include can still be removed
    other = add(client, "ng-b", "shop.example.net").json()
    assert cmd("nginx_apply", key=other["key"], domain="shop.example.net") == 404          # someone else's site
    sent = client.get("/v1/config", headers=nh(node)).json()["commands"]
    assert [c["kind"] for c in sent] == ["nginx_apply", "nginx_remove", "nginx_remove"] and all(c["signature"] for c in sent)
