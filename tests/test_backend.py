"""Backend: enrollment, tenant isolation, data minimisation, signing policy, artifacts. Offline (SQLite in memory, dev wallets)."""
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from stellar_sdk import Keypair as _K  # noqa: E402

_REL = _K.from_raw_ed25519_seed(bytes(range(7, 39)))      # a TEST release key; the real private key never touches this repo
os.environ.update(RELEASE_PUBKEY_HEX=_REL.raw_public_key().hex(), RELEASE_ADMIN_TOKEN="rel-admin", RATE_LIMITS="0")   # most tests make dozens of enrolls; the limit tests switch it on
os.environ.update(CLOUDILY_ENV="dev", DATABASE_URL="sqlite:///:memory:", FUND_VIA_FRIENDBOT="0", CHAIN_MIRROR="0",
                  PUBLIC_URL="http://backend.test", STORAGE_DIR=tempfile.mkdtemp(), AGGREGATOR_TOKEN="svc-token",
                  PRIVY_APP_ID="", PRIVY_APP_SECRET="")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from stellar_sdk import Account, Keypair, TransactionBuilder, TransactionEnvelope, scval  # noqa: E402

from backend import settings, wallets  # noqa: E402
from backend.app import app, state  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def hdr(user):
    return {"X-Dev-User": user}


def enroll(client, user="alice", name="n1"):
    tok = client.post("/v1/enrollment-tokens", headers=hdr(user)).json()["token"]
    r = client.post("/v1/enroll", json={"token": tok, "name": name})
    assert r.status_code == 200, r.text
    return tok, r.json()


def nh(node):
    return {"Authorization": "Bearer " + node["api_key"]}


def tx_xdr(address, fn="report", contract=None, source=None):
    return (TransactionBuilder(Account(source or address, 1), wallets.PASSPHRASE, 100)
            .add_time_bounds(0, int(time.time()) + 100)
            .append_invoke_contract_function_op(contract or settings.CONTRACT, fn, [scval.to_uint32(1)]).build().to_xdr())


def test_enroll_is_one_time_and_login_required(client):
    assert client.get("/v1/me").status_code == 401
    tok, node = enroll(client)
    assert node["address"].startswith("G") and node["api_key"].startswith("cb_") and node["contract_id"] == settings.CONTRACT
    assert client.post("/v1/enroll", json={"token": tok, "name": "again"}).status_code == 401
    assert client.post("/v1/enroll", json={"token": "enr_bogus", "name": "x"}).status_code == 401


def test_tenant_isolation(client):
    _, node = enroll(client, "alice", "a-node")
    assert client.get(f"/v1/nodes/{node['node_id']}", headers=hdr("alice")).status_code == 200
    assert client.get(f"/v1/nodes/{node['node_id']}", headers=hdr("bob")).status_code == 404
    assert client.get("/v1/nodes", headers=hdr("bob")).json() == []
    assert client.patch(f"/v1/nodes/{node['node_id']}/config", json={"enforce": True}, headers=hdr("bob")).status_code == 404
    assert client.delete(f"/v1/nodes/{node['node_id']}", headers=hdr("bob")).status_code == 404


def test_telemetry_drops_ips_and_events_are_opt_in(client):
    _, node = enroll(client, "carol", "c1")
    status = {"mode": "dry-run", "stats": {"flows": 5}, "blocked": [{"ip": "203.0.113.9"}], "secret": "x"}
    ev = [{"type": "attack", "src_ip": "203.0.113.9"}]
    client.post("/v1/telemetry", json={"status": status, "events": ev}, headers=nh(node))
    n = client.get(f"/v1/nodes/{node['node_id']}", headers=hdr("carol")).json()
    assert {k: v for k, v in n["status"].items() if k != "lifetime"} == {"mode": "dry-run", "stats": {"flows": 5}} and n["online"]   # the backend adds lifetime totals itself
    assert client.get(f"/v1/nodes/{node['node_id']}/events", headers=hdr("carol")).json() == []   # not stored by default
    client.patch("/v1/tenant", json={"store_events": True}, headers=hdr("carol"))
    client.post("/v1/telemetry", json={"status": {}, "events": ev}, headers=nh(node))
    assert client.get(f"/v1/nodes/{node['node_id']}/events", headers=hdr("carol")).json()[0]["src_ip"] == "203.0.113.9"


def test_config_and_signed_commands(client):
    _, node = enroll(client, "dave", "d1")
    nid = node["node_id"]
    cfg = client.get("/v1/config", headers=nh(node)).json()["config"]
    assert cfg["enforce"] is False and cfg["share_threats"] is False and cfg["min_confirmations"] == 2
    assert client.patch(f"/v1/nodes/{nid}/config", json={"min_confirmations": 0}, headers=hdr("dave")).status_code == 422
    client.patch(f"/v1/nodes/{nid}/config", json={"enforce": True}, headers=hdr("dave"))
    client.patch("/v1/tenant", json={"sharing": True}, headers=hdr("dave"))
    cfg = client.get("/v1/config", headers=nh(node)).json()["config"]
    assert cfg["enforce"] is True and cfg["share_threats"] is True
    assert client.post(f"/v1/nodes/{nid}/commands", json={"kind": "rm_rf"}, headers=hdr("dave")).status_code == 422
    ok = client.post(f"/v1/nodes/{nid}/commands", json={"kind": "unblock", "params": {"ip": "203.0.113.9"}}, headers=hdr("dave"))
    assert ok.status_code == 200
    c = client.get("/v1/config", headers=nh(node)).json()["commands"][0]
    msg = f"{c['id']}:{nid}:{c['kind']}:{json.dumps(c['params'], sort_keys=True, separators=(',', ':'))}:{c['expires']}"
    Keypair.from_public_key(node["platform_pubkey"]).verify(msg.encode(), bytes.fromhex(c["signature"]))  # nodes verify offline
    assert client.post(f"/v1/commands/{c['id']}/ack", headers=nh(node)).status_code == 200
    assert client.get("/v1/config", headers=nh(node)).json()["commands"] == []
    actions = [a["action"] for a in client.get("/v1/audit", headers=hdr("dave")).json()]
    assert "node.config" in actions and "command.create" in actions


def test_signing_policy(client):
    _, node = enroll(client, "erin", "e1")
    addr = node["address"]
    ok = client.post("/v1/sign", json={"tx_xdr": tx_xdr(addr)}, headers=nh(node))
    assert ok.status_code == 200
    env = TransactionEnvelope.from_xdr(tx_xdr(addr), wallets.PASSPHRASE)
    Keypair.from_public_key(addr).verify(env.hash(), bytes.fromhex(ok.json()["signature"]))  # a real ed25519 signature by the node wallet
    other_account = Keypair.random().public_key
    bad_xdrs = [tx_xdr(addr, "init"),                    # function not allowed
                tx_xdr(addr, source=other_account),      # not this node's account
                "AAAA"]                                  # not a transaction
    for bad in bad_xdrs:
        assert client.post("/v1/sign", json={"tx_xdr": bad}, headers=nh(node)).status_code == 403, bad
    other_contract = state.platform  # any valid contract id that is not ours
    from stellar_sdk import StrKey
    foreign = StrKey.encode_contract(bytes(32))
    assert client.post("/v1/sign", json={"tx_xdr": tx_xdr(addr, contract=foreign)}, headers=nh(node)).status_code == 403
    assert client.post("/v1/sign", json={"tx_xdr": tx_xdr(addr)}).status_code == 401
    del other_contract


def test_signing_rate_limit(client):
    _, node = enroll(client, "frank", "f1")
    codes = [client.post("/v1/sign", json={"tx_xdr": tx_xdr(node["address"])}, headers=nh(node)).status_code
             for _ in range(settings.SIGN_RATE_PER_MIN + 2)]
    assert codes[:settings.SIGN_RATE_PER_MIN] == [200] * settings.SIGN_RATE_PER_MIN and codes[-1] == 429


def test_message_signing_policy(client):
    _, node = enroll(client, "gina", "g1")
    h = hashlib.sha256(b"model").hexdigest()
    good = f"3:{h}:http://backend.test/v1/artifacts/{h}"
    r = client.post("/v1/sign-message", json={"message": good}, headers=nh(node))
    assert r.status_code == 200
    Keypair.from_public_key(node["address"]).verify(hashlib.sha256(good.encode()).digest(), bytes.fromhex(r.json()["signature"]))
    for bad in (f"3:{h}:http://evil.test/v1/artifacts/{h}", f"3:{h}:http://backend.test/v1/artifacts/{'0' * 64}", "anything"):
        assert client.post("/v1/sign-message", json={"message": bad}, headers=nh(node)).status_code == 403


def test_artifacts_content_addressed_and_authenticated(client):
    _, node = enroll(client, "hank", "h1")
    body = b"report-bytes"
    sha = hashlib.sha256(body).hexdigest()
    assert client.put(f"/v1/artifacts/{sha}", content=body).status_code == 401
    assert client.put(f"/v1/artifacts/{'0' * 64}", content=body, headers=nh(node)).status_code == 422   # the name must equal the hash
    assert client.put(f"/v1/artifacts/{sha}", content=body, headers=nh(node)).json()["url"] == f"http://backend.test/v1/artifacts/{sha}"
    assert client.get(f"/v1/artifacts/{sha}").status_code == 401
    _, other = enroll(client, "ivy", "i1")
    assert client.get(f"/v1/artifacts/{sha}", headers=nh(other)).content == body                          # any enrolled node can fetch
    assert client.get(f"/v1/artifacts/{sha}", headers={"Authorization": "Bearer svc-token"}).content == body  # and the aggregator
    big = b"x" * (settings.MAX_ARTIFACT_BYTES + 1)
    assert client.put(f"/v1/artifacts/{hashlib.sha256(big).hexdigest()}", content=big, headers=nh(node)).status_code == 413


def test_revoked_node_is_locked_out(client):
    _, node = enroll(client, "jack", "j1")
    assert client.get("/v1/config", headers=nh(node)).status_code == 200
    client.delete(f"/v1/nodes/{node['node_id']}", headers=hdr("jack"))
    assert client.get("/v1/config", headers=nh(node)).status_code == 401
    assert client.post("/v1/sign", json={"tx_xdr": tx_xdr(node["address"])}, headers=nh(node)).status_code == 401


def test_threats_never_leak_reporter_addresses(client):
    _, node = enroll(client, "kim", "k1")
    state.chain_cache = {"updated": time.time(),
                         "fl": {"round": 2, "current_model": None, "submissions": [{"sample_count": 7, "contributor": node["address"]}]},
                         "threats": [{"indicator": "203.0.113.5", "severity": 90, "attack_type": 1, "first_seen": 1,
                                      "reporters": [node["address"], "GOTHER"]}]}
    t = client.get("/v1/threats", headers=hdr("kim")).json()["threats"][0]
    assert t["reporters"] == 2 and t["mine"] is True and "GOTHER" not in str(t)
    assert client.get("/v1/threats", headers=hdr("lee")).json()["threats"][0]["mine"] is False
    fl = client.get("/v1/fl", headers=hdr("kim")).json()
    assert fl["round"] == 2 and fl["submissions"] == [{"samples": 7, "mine": True}]


def test_production_refuses_unsafe_config(monkeypatch):
    monkeypatch.setattr(settings, "PROD", True)
    monkeypatch.setattr(settings, "PRIVY_APP_ID", "")
    with pytest.raises(RuntimeError, match="production needs"):
        settings.check_production()
    for k, v in (("PRIVY_APP_ID", "a"), ("PRIVY_APP_SECRET", "b"), ("PLATFORM_SECRET", "c"), ("AGGREGATOR_TOKEN", "d")):
        monkeypatch.setattr(settings, k, v)
    monkeypatch.setattr(settings, "DEV_AUTH", True)
    with pytest.raises(RuntimeError, match="DEV_AUTH"):
        settings.check_production()
    monkeypatch.setattr(settings, "DEV_AUTH", False)
    monkeypatch.setattr(settings, "DASHBOARD_ORIGINS", ["https://app.example.com"])
    monkeypatch.setattr(settings, "TRUST_PROXY", True)
    settings.check_production()


def test_cleanup_keeps_the_live_global_model_and_expires_old_artifacts(client):
    from backend import db
    from backend.app import cleanup_once
    from backend.db import Artifact
    live, old = "a" * 64, "b" * 64
    for sha in (live, old):
        (settings.STORAGE_DIR / sha).write_bytes(b"x")
    s = next(db.session())
    long_ago = time.time() - (settings.ARTIFACT_TTL_DAYS + 1) * 86400
    s.add_all([Artifact(sha256=live, size=1, created=long_ago), Artifact(sha256=old, size=1, created=long_ago)])
    s.commit()
    state.chain_cache = {"updated": time.time(), "threats": [], "fl": {"current_model": {"model_hash": live, "round": 1}, "round": 2, "submissions": []}}
    cleanup_once(s)
    assert (settings.STORAGE_DIR / live).exists() and not (settings.STORAGE_DIR / old).exists()
    assert s.get(Artifact, live) is not None and s.get(Artifact, old) is None


def test_install_script_and_downloads(client, tmp_path, monkeypatch):
    """The dashboard's install command fetches /install.sh; the script downloads the binary from /dl and verifies its checksum."""
    r = client.get("/install.sh")
    assert r.status_code == 200 and r.text.startswith("#!/bin/sh")
    assert "http://backend.test" in r.text and "__BACKEND__" not in r.text and "__DOWNLOAD__" not in r.text
    assert '*__BACKEND_""_*' in r.text   # the template guard must survive substitution (it once got rewritten and every served script refused to run)
    assert 'DL_BASE="${CLOUDILY_DOWNLOAD_URL:-http://backend.test/dl}"' in r.text
    # the systemd unit inside the script is the one in packaging/ (no drift)
    unit = (Path(__file__).resolve().parent.parent / "packaging" / "cloudily-agent.service").read_text()
    assert unit in r.text
    # the root step that installs staged updates is the one in packaging/, and the release public key is embedded (as PEM, matching the raw key)
    assert (Path(__file__).resolve().parent.parent / "packaging" / "apply-update.sh").read_text() in r.text
    assert (Path(__file__).resolve().parent.parent / "packaging" / "nginx-apply.sh").read_text() in r.text    # so is the nginx helper
    assert "__RELEASE_PUBKEY__" not in r.text and "-----BEGIN PUBLIC KEY-----" in r.text
    import base64 as _b64
    pem = r.text.split("-----BEGIN PUBLIC KEY-----\n")[1].split("\n-----END")[0]
    assert _b64.b64decode(pem)[-32:].hex() == settings.RELEASE_PUBKEY_HEX
    # /dl serves a fixed list of files, nothing else
    monkeypatch.setattr(settings, "AGENT_DIST_DIR", tmp_path)
    (tmp_path / "cloudily-agent-x86_64").write_bytes(b"\x7fELF-fake")
    (tmp_path / "secret.txt").write_text("nope")
    assert client.get("/dl/cloudily-agent-x86_64").content == b"\x7fELF-fake"
    assert client.get("/dl/SHA256SUMS").status_code == 404          # allowed name, file missing
    assert client.get("/dl/secret.txt").status_code == 404          # not on the list
    assert client.get("/dl/..%2F..%2Fetc%2Fpasswd").status_code == 404
    assert client.get("/dl/../backend/app.py").status_code == 404
    monkeypatch.setattr(settings, "AGENT_DOWNLOAD_URL", "https://dl.example.com/rel")
    assert 'http://backend.test/dl' not in client.get("/install.sh").text and "https://dl.example.com/rel" in client.get("/install.sh").text


# ---------------------------------------------------------------- control plane: modes, rules, kill switch, allowlist
def _ruleset_ok(rs, node_id):
    """The check a node makes: the platform key signed exactly this document for this node."""
    body = {k: rs[k] for k in ("mode", "kill", "allow", "rules")}
    msg = f"ruleset:{node_id}:{rs['seq']}:{json.dumps(body, sort_keys=True, separators=(',', ':'))}"
    try:
        state.platform.verify(msg.encode(), bytes.fromhex(rs["signature"]))
        return True
    except Exception:
        return False


def _cfg(client, node):
    return client.get("/v1/config", headers=nh(node)).json()


def test_modes_and_the_approval_flow(client):
    _, node = enroll(client, "rules-a", "n")
    nid, me = node["node_id"], hdr("rules-a")
    # off by default: proposals are ignored, nothing is enforced
    assert _cfg(client, node)["ruleset"]["mode"] == "off"
    assert client.post("/v1/rules", json={"target": "203.0.113.5"}, headers=nh(node)).json()["state"] == "ignored"
    # approve mode: the proposal waits for a person
    client.patch(f"/v1/nodes/{nid}/config", json={"mode": "approve"}, headers=me)
    r = client.post("/v1/rules", json={"target": "203.0.113.5", "reason": "model 0.99", "source": "model"}, headers=nh(node)).json()
    assert r["state"] == "pending"
    assert client.post("/v1/rules", json={"target": "203.0.113.5"}, headers=nh(node)).json()["id"] == r["id"]   # no duplicate
    rs0 = _cfg(client, node)["ruleset"]
    assert rs0["mode"] == "approve" and rs0["rules"] == [] and _ruleset_ok(rs0, nid)
    # a person approves: now it is in the signed set, with a higher sequence number
    done = client.post(f"/v1/rules/{r['id']}/action", json={"action": "approve"}, headers=me).json()
    assert done["state"] == "active" and done["expires"] > time.time()
    rs1 = _cfg(client, node)["ruleset"]
    assert [x["target"] for x in rs1["rules"]] == ["203.0.113.5"] and _ruleset_ok(rs1, nid) and rs1["seq"] > rs0["seq"]
    # tampering with the document breaks the signature
    assert not _ruleset_ok({**rs1, "rules": []}, nid) and not _ruleset_ok(rs1, "another-node")
    # disable removes it from the set, enable restores it, revoke ends it for good
    client.post(f"/v1/rules/{r['id']}/action", json={"action": "disable"}, headers=me)
    assert _cfg(client, node)["ruleset"]["rules"] == []
    client.post(f"/v1/rules/{r['id']}/action", json={"action": "enable"}, headers=me)
    assert len(_cfg(client, node)["ruleset"]["rules"]) == 1
    assert client.post(f"/v1/rules/{r['id']}/action", json={"action": "approve"}, headers=me).status_code == 409   # not pending any more
    client.post(f"/v1/rules/{r['id']}/action", json={"action": "revoke"}, headers=me)
    rs2 = _cfg(client, node)["ruleset"]
    assert rs2["rules"] == [] and rs2["seq"] > rs1["seq"]
    assert client.post(f"/v1/rules/{r['id']}/action", json={"action": "enable"}, headers=me).status_code == 409   # revoked is final


def test_auto_mode_reject_edit_and_legacy_enforce(client):
    _, node = enroll(client, "rules-b", "n")
    nid, me = node["node_id"], hdr("rules-b")
    client.patch(f"/v1/nodes/{nid}/config", json={"enforce": True}, headers=me)           # older dashboards and agents
    assert _cfg(client, node)["ruleset"]["mode"] == "auto" and _cfg(client, node)["config"]["enforce"] is True
    r = client.post("/v1/rules", json={"target": "198.51.100.0/24", "ttl_sec": 600}, headers=nh(node)).json()
    assert r["state"] == "active"                                                          # auto: enforced at once
    edited = client.patch(f"/v1/rules/{r['id']}", json={"ttl_sec": 7200}, headers=me).json()
    assert edited["ttl_sec"] == 7200 and edited["expires"] > time.time() + 7000
    client.patch(f"/v1/nodes/{nid}/config", json={"mode": "approve"}, headers=me)
    p = client.post("/v1/rules", json={"target": "198.51.100.77"}, headers=nh(node)).json()
    assert p["state"] == "pending"
    assert client.post(f"/v1/rules/{p['id']}/action", json={"action": "reject"}, headers=me).json()["state"] == "rejected"
    assert [x["target"] for x in client.get(f"/v1/rules?node_id={nid}&state=rejected", headers=me).json()] == ["198.51.100.77"]


def test_rule_expiry_and_node_reports(client):
    _, node = enroll(client, "rules-c", "n")
    nid, me = node["node_id"], hdr("rules-c")
    client.patch(f"/v1/nodes/{nid}/config", json={"mode": "auto"}, headers=me)
    r = client.post("/v1/rules", json={"target": "203.0.113.9"}, headers=nh(node)).json()
    from backend import db as _db
    from backend.db import Rule
    with _db._Session() as s:                                   # time passes
        s.get(Rule, r["id"]).expires = time.time() - 1
        s.commit()
    rs = _cfg(client, node)["ruleset"]
    assert rs["rules"] == [] and client.get("/v1/rules?state=expired", headers=me).json()[0]["id"] == r["id"]
    r2 = client.post("/v1/rules", json={"target": "203.0.113.10"}, headers=nh(node)).json()
    client.post(f"/v1/rules/{r2['id']}/report", json={"state": "failed"}, headers=nh(node))
    assert client.get("/v1/rules?state=revoked", headers=me).json()[0]["id"] == r2["id"]
    _, other = enroll(client, "rules-c2", "n")                  # a node cannot report on another node's rule
    assert client.post(f"/v1/rules/{r2['id']}/report", json={"state": "expired"}, headers=nh(other)).status_code == 404


def test_kill_switch_and_allowlist(client):
    _, node = enroll(client, "rules-d", "n")
    nid, me = node["node_id"], hdr("rules-d")
    client.patch(f"/v1/nodes/{nid}/config", json={"mode": "auto"}, headers=me)
    client.post("/v1/rules", json={"target": "203.0.113.20"}, headers=nh(node))
    client.post(f"/v1/nodes/{nid}/rules", json={"kind": "ratelimit", "target": "ssh-syn", "params": {"match": "syn", "port": 22, "rate": 10}}, headers=me)
    assert len(_cfg(client, node)["ruleset"]["rules"]) == 2
    before = _cfg(client, node)["ruleset"]["seq"]
    assert client.put("/v1/tenant/control", json={"kill_switch": True}, headers=me).json()["kill_switch"] is True
    rs = _cfg(client, node)
    assert rs["ruleset"]["kill"] and rs["ruleset"]["rules"] == [] and rs["ruleset"]["mode"] == "off" and rs["config"]["enforce"] is False
    assert rs["ruleset"]["seq"] > before and _ruleset_ok(rs["ruleset"], nid)
    assert client.post("/v1/rules", json={"target": "203.0.113.21"}, headers=nh(node)).json()["state"] == "ignored"      # nothing proposed while killed
    client.put("/v1/tenant/control", json={"kill_switch": False}, headers=me)
    assert len(_cfg(client, node)["ruleset"]["rules"]) == 2                                                                # the rules come back
    # allowlist: never blocked, whoever asks
    client.put("/v1/tenant/control", json={"allowlist": ["198.51.100.0/24", "203.0.113.200"]}, headers=me)
    assert client.post("/v1/rules", json={"target": "198.51.100.9"}, headers=nh(node)).json()["state"] == "ignored"
    assert client.post(f"/v1/nodes/{nid}/rules", json={"kind": "block", "target": "203.0.113.200"}, headers=me).status_code == 409
    assert _cfg(client, node)["ruleset"]["allow"] == ["198.51.100.0/24", "203.0.113.200/32"]
    assert [a["action"] for a in client.get("/v1/audit", headers=me).json() if a["action"].startswith(("kill_switch", "allowlist"))]


def test_rules_are_tenant_private_and_validated(client):
    _, node = enroll(client, "rules-e", "n")
    nid, me = node["node_id"], hdr("rules-e")
    client.patch(f"/v1/nodes/{nid}/config", json={"mode": "auto"}, headers=me)
    r = client.post("/v1/rules", json={"target": "203.0.113.30"}, headers=nh(node)).json()
    other = hdr("rules-mallory")
    assert client.get("/v1/rules", headers=other).json() == []
    assert client.post(f"/v1/rules/{r['id']}/action", json={"action": "revoke"}, headers=other).status_code == 404
    assert client.patch(f"/v1/rules/{r['id']}", json={"ttl_sec": 60}, headers=other).status_code == 404
    assert client.post(f"/v1/nodes/{nid}/rules", json={"kind": "block", "target": "203.0.113.31"}, headers=other).status_code == 404
    assert client.put("/v1/tenant/control", json={"kill_switch": True}, headers=other).status_code == 200      # their own tenant only
    assert _cfg(client, node)["ruleset"]["kill"] is False
    for bad in ({"kind": "block", "target": "10.0.0.0/7"}, {"kind": "block", "target": "not-an-ip"}, {"kind": "block", "target": "2001:db8::1"},
                {"kind": "ratelimit", "target": "x y", "params": {"match": "syn", "rate": 5}}, {"kind": "ratelimit", "target": "ok", "params": {"match": "syn"}},
                {"kind": "ratelimit", "target": "ok", "params": {"match": "bogus", "rate": 5}}, {"kind": "ratelimit", "target": "ok", "params": {"match": "syn", "rate": 0}},
                {"kind": "block", "target": "203.0.113.40", "params": {"x": 1}}, {"kind": "exec", "target": "x"}):
        assert client.post(f"/v1/nodes/{nid}/rules", json=bad, headers=me).status_code == 422, bad
    assert client.post("/v1/rules", json={"kind": "ratelimit", "target": "x"}, headers=nh(node)).status_code == 422      # agents may only propose blocks
    assert client.post("/v1/rules", json={"target": "203.0.113.50"}).status_code == 401


def test_unblock_command_revokes_the_rule(client):
    _, node = enroll(client, "rules-f", "n")
    nid, me = node["node_id"], hdr("rules-f")
    client.patch(f"/v1/nodes/{nid}/config", json={"mode": "auto"}, headers=me)
    client.post("/v1/rules", json={"target": "203.0.113.60"}, headers=nh(node))
    assert len(_cfg(client, node)["ruleset"]["rules"]) == 1
    assert client.post(f"/v1/nodes/{nid}/commands", json={"kind": "unblock", "params": {"ip": "203.0.113.60"}}, headers=me).status_code == 200
    assert _cfg(client, node)["ruleset"]["rules"] == []          # the signed set no longer re-blocks it
    assert client.get("/v1/rules?state=revoked", headers=me).json()[0]["target"] == "203.0.113.60"


# ---------------------------------------------------------------- releases: signed manifests, channels, staged rollout, halt
def _release(version="0.2.0", channel="stable", tamper_sig=False, key=None):
    """A signed manifest for two fake binaries, exactly the shape packaging/build_release.py produces."""
    key = key or _REL
    bins = {"x86_64": b"\x7fELF" + bytes([1]) * 2000, "aarch64": b"\x7fELF" + bytes([2]) * 2000}
    manifest = json.dumps({"version": version, "channel": channel, "created": 1,
                           "binaries": {a: {"file": f"cloudily-agent-{a}", "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for a, b in bins.items()}},
                          sort_keys=True, separators=(",", ":"))
    sig = key.sign(manifest.encode()).hex()
    return bins, manifest, ("00" * 64 if tamper_sig else sig)


ADMIN = {"Authorization": "Bearer rel-admin"}


def _publish(client, tmp_path, monkeypatch, version="0.2.0", channel="stable", rollout=0, **kw):
    monkeypatch.setattr(settings, "AGENT_DIST_DIR", tmp_path)
    bins, manifest, sig = _release(version, channel, **kw)
    for a, b in bins.items():
        assert client.put(f"/v1/admin/releases/{version}/files/cloudily-agent-{a}", content=b, headers=ADMIN).status_code == 200
    return client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig, "rollout_percent": rollout}, headers=ADMIN), bins, manifest, sig


def test_only_the_maintainer_publishes_and_only_signed_manifests_are_accepted(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_DIST_DIR", tmp_path)
    bins, manifest, sig = _release("0.2.1")
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}).status_code == 401
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}, headers={"Authorization": "Bearer wrong"}).status_code == 401
    _, node = enroll(client, "rel-a", "n")
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}, headers=nh(node)).status_code == 401      # a node key is not an admin
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}, headers=hdr("rel-a")).status_code == 401  # nor is a customer login
    for a, b in bins.items():
        client.put(f"/v1/admin/releases/0.2.1/files/cloudily-agent-{a}", content=b, headers=ADMIN)
    bad_key = Keypair.random()
    _, m2, s2 = _release("0.2.1", key=bad_key)
    assert client.post("/v1/admin/releases", json={"manifest": m2, "signature": s2}, headers=ADMIN).status_code == 422                  # signed with another key
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": "00" * 64}, headers=ADMIN).status_code == 422      # bad signature
    assert client.post("/v1/admin/releases", json={"manifest": manifest.replace("0.2.1", "9.9.9"), "signature": sig}, headers=ADMIN).status_code == 422
    r = client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["rollout_percent"] == 0                                                                    # nobody is offered it until rolled out
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}, headers=ADMIN).status_code == 409           # versions are immutable
    assert client.put("/v1/admin/releases/0.2.1/files/cloudily-agent-x86_64", content=b"ELF" + b"evil" * 600, headers=ADMIN).status_code == 409   # and so are their files


def test_a_binary_that_does_not_match_the_signed_manifest_is_refused(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_DIST_DIR", tmp_path)
    bins, manifest, sig = _release("0.2.2")
    client.put("/v1/admin/releases/0.2.2/files/cloudily-agent-x86_64", content=bins["x86_64"], headers=ADMIN)
    client.put("/v1/admin/releases/0.2.2/files/cloudily-agent-aarch64", content=b"\x7fELF" + b"evil" * 600, headers=ADMIN)        # swapped after signing
    assert client.post("/v1/admin/releases", json={"manifest": manifest, "signature": sig}, headers=ADMIN).status_code == 422
    assert client.put("/v1/admin/releases/0.2.2/files/../../x", content=b"x" * 2000, headers=ADMIN).status_code in (404, 405, 422)
    assert client.put("/v1/admin/releases/0.2.2/files/evil.sh", content=b"x" * 2000, headers=ADMIN).status_code == 422


def test_rollout_halt_channels_and_the_offer_a_node_sees(client, tmp_path, monkeypatch):
    r, bins, manifest, sig = _publish(client, tmp_path, monkeypatch, "0.3.0", "stable", rollout=0)
    assert r.status_code == 200
    _, node = enroll(client, "rel-b", "n")
    nid, me = node["node_id"], hdr("rel-b")
    offer = client.get("/v1/releases/latest?arch=aarch64", headers=nh(node)).json()
    assert offer["version"] == "0.3.0" and offer["eligible"] is False and offer["manifest"] == manifest and offer["signature"] == sig
    assert offer["url"] == "http://backend.test/dl/releases/0.3.0/cloudily-agent-aarch64"
    assert client.get(offer["url"].replace("http://backend.test", "")).content == bins["aarch64"]                                          # the download route
    client.patch("/v1/admin/releases/0.3.0", json={"rollout_percent": 100}, headers=ADMIN)
    assert client.get("/v1/releases/latest", headers=nh(node)).json()["eligible"] is True
    client.patch("/v1/admin/releases/0.3.0", json={"halted": True}, headers=ADMIN)                                                         # a bad release: pulled
    assert client.get("/v1/releases/latest", headers=nh(node)).json() == {"none": True} or client.get("/v1/releases/latest", headers=nh(node)).json()["version"] != "0.3.0"
    assert client.get("/v1/releases/0.3.0", headers=nh(node)).status_code == 404
    assert client.post(f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "0.3.0"}}, headers=me).status_code == 409   # nor can it be pushed by hand
    client.patch("/v1/admin/releases/0.3.0", json={"halted": False}, headers=ADMIN)
    # channels: a beta release is invisible to a stable node
    _publish(client, tmp_path, monkeypatch, "0.4.0", "beta", rollout=100)
    assert client.get("/v1/releases/latest", headers=nh(node)).json()["version"] == "0.3.0"
    client.patch(f"/v1/nodes/{nid}/config", json={"update": {"channel": "beta"}}, headers=me)
    assert client.get("/v1/releases/latest", headers=nh(node)).json()["version"] == "0.4.0"
    assert client.get("/v1/nodes/" + nid, headers=me).json()["config"]["update"] == {"mode": "manual", "channel": "beta"}              # policy merged, mode kept
    assert client.patch(f"/v1/nodes/{nid}/config", json={"update": {"mode": "yolo"}}, headers=me).status_code == 422
    assert client.patch(f"/v1/nodes/{nid}/config", json={"update": {"evil": 1}}, headers=me).status_code == 422
    # the list for the dashboard needs a login
    assert client.get("/v1/releases").status_code == 401
    assert {x["version"] for x in client.get("/v1/releases", headers=me).json()} >= {"0.3.0", "0.4.0"}


def test_manual_update_command_and_rollout_buckets(client, tmp_path, monkeypatch):
    _publish(client, tmp_path, monkeypatch, "0.5.0", "stable", rollout=0)
    _, node = enroll(client, "rel-c", "n")
    nid, me = node["node_id"], hdr("rel-c")
    assert client.post(f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "9.9.9"}}, headers=me).status_code == 422
    assert client.post(f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "0.5.0", "x": 1}}, headers=me).status_code == 422
    assert client.post(f"/v1/nodes/{nid}/commands", json={"kind": "update", "params": {"version": "0.5.0"}}, headers=me).status_code == 200   # an administrator's choice ignores rollout
    cmds = client.get("/v1/config", headers=nh(node)).json()["commands"]
    assert [c["kind"] for c in cmds] == ["update"] and cmds[0]["params"] == {"version": "0.5.0"} and cmds[0]["signature"]
    assert client.get("/v1/releases/0.5.0", headers=nh(node)).json()["eligible"] is True
    from backend.releases import bucket
    ids = [f"node-{i}" for i in range(2000)]
    share = sum(bucket(i) < 25 for i in ids) / len(ids)
    assert 0.20 < share < 0.30, share                      # a 25% rollout reaches about a quarter of the fleet
    assert bucket("node-7") == bucket("node-7")           # and always the same quarter


def test_a_new_release_at_a_small_rollout_does_not_hide_the_previous_one(client, tmp_path, monkeypatch):
    _publish(client, tmp_path, monkeypatch, "0.6.0", "stable", rollout=100)
    _publish(client, tmp_path, monkeypatch, "0.7.0", "stable", rollout=0)           # the newest, offered to nobody yet
    _, node = enroll(client, "rel-d", "n")
    offer = client.get("/v1/releases/latest", headers=nh(node)).json()
    assert offer["version"] == "0.6.0" and offer["eligible"] is True                  # the node is offered what covers it
    client.patch("/v1/admin/releases/0.7.0", json={"rollout_percent": 100}, headers=ADMIN)
    assert client.get("/v1/releases/latest", headers=nh(node)).json()["version"] == "0.7.0"
    client.patch("/v1/admin/releases/0.7.0", json={"rollout_percent": 0, "halted": True}, headers=ADMIN)
    assert client.get("/v1/releases/latest", headers=nh(node)).json()["version"] == "0.6.0"


# ---------------------------------------------------------------- abuse protection
@pytest.fixture
def limited(monkeypatch):
    from backend import limits
    monkeypatch.setattr(settings, "RATE_LIMITS", True)
    limits.reset()
    now = [1000.0]
    monkeypatch.setattr(limits, "clock", lambda: now[0])
    yield now
    limits.reset()


def test_enrollment_guessing_is_slowed_then_a_minute_later_allowed_again(client, limited):
    codes = [client.post("/v1/enroll", json={"token": f"enr_guess{i}", "name": "x"}).status_code for i in range(14)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429] * 4                       # 10 guesses a minute, then refused
    assert client.post("/v1/enroll", json={"token": "enr_x", "name": "x"}).headers["retry-after"]
    limited[0] += 61
    assert client.post("/v1/enroll", json={"token": "enr_y", "name": "x"}).status_code == 401


def test_failed_logins_lock_the_address_out_but_other_addresses_and_valid_users_are_unaffected(client, limited):
    for i in range(30):
        assert client.get("/v1/me", headers={"Authorization": f"Bearer bogus{i}"}).status_code == 401
    assert client.get("/v1/me", headers={"Authorization": "Bearer another"}).status_code == 429       # this address is locked out
    assert client.get("/v1/me", headers={"X-Dev-User": "alice"}).status_code == 429
    limited[0] += 61
    assert client.get("/v1/me", headers=hdr("alice")).status_code == 200                              # a minute later it works again


def test_authenticated_traffic_is_limited_per_credential_not_per_address(client, limited):
    from backend import limits
    _, a = enroll(client, "lim-a", "n")
    _, b = enroll(client, "lim-b", "n")
    limits.reset()
    for _ in range(limits.CREDENTIAL_PER_MIN):
        limits._over(limits._hits[("cred", __import__("hashlib").sha256(nh(a)["Authorization"].encode()).hexdigest()[:24])], limits.CREDENTIAL_PER_MIN, limited[0])
    assert client.get("/v1/config", headers=nh(a)).status_code == 429                                 # node A used its allowance
    assert client.get("/v1/config", headers=nh(b)).status_code == 200                                 # node B, same address, is untouched


def test_client_address_comes_from_the_proxy_header_only_when_trusted(monkeypatch):
    from types import SimpleNamespace
    from backend import limits
    req = lambda h: SimpleNamespace(headers=h, client=SimpleNamespace(host="172.18.0.5"))
    forged = {"x-forwarded-for": "6.6.6.6, 203.0.113.9", "cf-connecting-ip": "198.51.100.7"}
    monkeypatch.setattr(settings, "TRUST_PROXY_MODE", "0"); monkeypatch.setattr(settings, "TRUST_PROXY", False)
    assert limits.client_ip(req(forged)) == "172.18.0.5"                                # not behind a proxy: headers are ignored
    monkeypatch.setattr(settings, "TRUST_PROXY_MODE", "1"); monkeypatch.setattr(settings, "TRUST_PROXY", True)
    assert limits.client_ip(req(forged)) == "203.0.113.9"                               # the LAST entry: what our proxy appended, not what the client claims first
    monkeypatch.setattr(settings, "TRUST_PROXY_MODE", "cloudflare")
    assert limits.client_ip(req(forged)) == "198.51.100.7"
    assert limits.client_ip(req({"x-forwarded-for": "203.0.113.9"})) == "203.0.113.9"   # no Cloudflare header: fall back to the proxy list


def test_oversized_bodies_and_headers(client, monkeypatch):
    assert client.put("/v1/artifacts/" + "a" * 64, content=b"x" * (7 << 20), headers={"Authorization": "Bearer svc-token"}).status_code == 413
    r = client.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["referrer-policy"] == "no-referrer"
    assert client.get("/v1/me", headers=hdr("alice")).headers["cache-control"] == "no-store"


def test_production_refuses_unsafe_settings(monkeypatch):
    for k, v in dict(PROD=True, PRIVY_APP_ID="x", PRIVY_APP_SECRET="y", PLATFORM_SECRET="s", AGGREGATOR_TOKEN="t", DEV_AUTH=False,
                     DASHBOARD_ORIGINS=["https://app.example.com"], RATE_LIMITS=True, TRUST_PROXY=True).items():
        monkeypatch.setattr(settings, k, v)
    settings.check_production()                                                        # a safe configuration passes
    for k, v, why in (("DEV_AUTH", True, "DEV_AUTH"), ("DASHBOARD_ORIGINS", ["http://localhost:3002"], "DASHBOARD_ORIGINS"), ("DASHBOARD_ORIGINS", ["http://app.example.com"], "https"),
                      ("DASHBOARD_ORIGINS", [], "DASHBOARD_ORIGINS"), ("TRUST_PROXY", False, "TRUST_PROXY")):
        with monkeypatch.context() as m:
            m.setattr(settings, k, v)
            with pytest.raises(RuntimeError, match=why):
                settings.check_production()


def test_ssh_thresholds_are_a_dashboard_setting_and_validated(client):
    _, node = enroll(client, "l7-ssh", "n")
    nid, me = node["node_id"], hdr("l7-ssh")
    assert client.get("/v1/config", headers=nh(node)).json()["config"]["l7"]["ssh_fails"] == 5
    r = client.patch(f"/v1/nodes/{nid}/config", json={"l7": {"ssh_fails": 8, "ssh_fails_day": 25}}, headers=me)
    assert r.status_code == 200
    l7 = client.get("/v1/config", headers=nh(node)).json()["config"]["l7"]
    assert (l7["ssh_fails"], l7["ssh_fails_day"], l7["scan_paths"]) == (8, 25, 3)         # merged: the other thresholds keep their values
    for bad in ({"ssh_fails": 0}, {"ssh_fails_day": 10**6}, {"ssh_fail": 3}):
        assert client.patch(f"/v1/nodes/{nid}/config", json={"l7": bad}, headers=me).status_code == 422


def test_single_rules_can_be_switched_off_and_only_known_rules_are_accepted(client):
    _, node = enroll(client, "l7-off", "n")
    nid, me = node["node_id"], hdr("l7-off")
    assert client.get("/v1/config", headers=nh(node)).json()["config"]["l7"]["disabled"] == []
    r = client.patch(f"/v1/nodes/{nid}/config", json={"l7": {"disabled": ["syn-scan", "flood", "flood"]}}, headers=me)
    assert r.status_code == 200
    l7 = client.get("/v1/config", headers=nh(node)).json()["config"]["l7"]
    assert l7["disabled"] == ["flood", "syn-scan"] and l7["ssh_fails"] == 5                  # de-duplicated, and the thresholds are untouched
    client.patch(f"/v1/nodes/{nid}/config", json={"l7": {"ssh_fails": 7}}, headers=me)       # changing a threshold keeps the switches
    assert client.get("/v1/config", headers=nh(node)).json()["config"]["l7"]["disabled"] == ["flood", "syn-scan"]
    for bad in (["no-such-rule"], ["ssh-bruteforce"] * 10 + ["flood"], "flood"):
        assert client.patch(f"/v1/nodes/{nid}/config", json={"l7": {"disabled": bad}}, headers=me).status_code == 422
    assert client.patch(f"/v1/nodes/{nid}/config", json={"l7": {"disabled": []}}, headers=me).status_code == 200
    assert client.get("/v1/config", headers=nh(node)).json()["config"]["l7"]["disabled"] == []


def test_lifetime_totals_survive_agent_restarts_and_cannot_be_set_by_a_node(client):
    from backend import lifetime
    # pure: counting across a restart (uptime goes down) and a counter that falls
    a = lifetime.update(None, {"uptime_sec": 100, "stats": {"flows": 50, "attacks": 2}, "l7": {"detections": 3}})
    assert (a["flows"], a["attacks"], a["detections"]) == (50, 2, 3)
    b = lifetime.update({"lifetime": a}, {"uptime_sec": 160, "stats": {"flows": 80, "attacks": 2}, "l7": {"detections": 4}})
    assert (b["flows"], b["attacks"], b["detections"]) == (80, 2, 4)           # only the difference is added
    c = lifetime.update({"lifetime": b}, {"uptime_sec": 5, "stats": {"flows": 10, "attacks": 1}, "l7": {"detections": 0}})
    assert (c["flows"], c["attacks"], c["detections"]) == (90, 3, 4)           # restarted: its whole count is new
    d = lifetime.update({"lifetime": c}, {"uptime_sec": 65, "stats": {"flows": 40}})   # attacks/detections not reported: untouched
    assert (d["flows"], d["attacks"], d["detections"]) == (120, 3, 4)
    # over the API: a node that reports its own "lifetime" cannot inflate it, and the totals reach the dashboard
    _, node = enroll(client, "lt", "n")
    nid, me = node["node_id"], hdr("lt")
    post = lambda st: client.post("/v1/telemetry", json={"status": st}, headers=nh(node))
    post({"uptime_sec": 50, "stats": {"flows": 10, "attacks": 1}, "l7": {"detections": 2}, "lifetime": {"attacks": 10**9}})
    post({"uptime_sec": 110, "stats": {"flows": 25, "attacks": 1}, "l7": {"detections": 5}})
    post({"uptime_sec": 3, "stats": {"flows": 4, "attacks": 0}, "l7": {"detections": 1}})
    life = client.get(f"/v1/nodes/{nid}", headers=me).json()["status"]["lifetime"]
    assert (life["flows"], life["attacks"], life["detections"]) == (29, 1, 6)


class _Resp:
    def __init__(self, status=200, body=None):
        self.status_code, self._body, self.ok = status, body or {}, status < 400

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def test_wallet_balance_funded_unfunded_and_unreachable(client, monkeypatch):
    _, node = enroll(client, "wal-a", "w1")
    wallets._balances.clear()
    monkeypatch.setattr(wallets.requests, "get", lambda *a, **k: _Resp(200, {"balances": [{"asset_type": "native", "balance": "9999.5"}]}))
    b = client.get("/v1/wallets", headers=hdr("wal-a")).json()[node["node_id"]]
    assert b["exists"] is True and b["xlm"] == 9999.5 and b["low"] is False and b["address"]
    wallets._balances.clear()
    monkeypatch.setattr(wallets.requests, "get", lambda *a, **k: _Resp(404))
    b = client.get("/v1/wallets", headers=hdr("wal-a")).json()[node["node_id"]]
    assert b["exists"] is False and b["xlm"] == 0 and b["low"] is True
    wallets._balances.clear()
    monkeypatch.setattr(wallets.requests, "get", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    b = client.get("/v1/wallets", headers=hdr("wal-a")).json()[node["node_id"]]
    assert b["exists"] is None and "error" in b            # an outage is shown as unknown, never as an empty wallet
    assert client.get("/v1/wallets", headers=hdr("wal-b")).json() == {}      # another tenant sees none of it


def test_wallet_topup_is_testnet_only_limited_and_tenant_scoped(client, monkeypatch):
    _, node = enroll(client, "wal-c", "w2")
    nid = node["node_id"]
    url = f"/v1/nodes/{nid}/wallet/fund"
    assert client.post(url, headers=hdr("wal-c")).status_code == 403          # FUND_VIA_FRIENDBOT is off in tests
    monkeypatch.setattr(settings, "FUND_VIA_FRIENDBOT", True)
    wallets._balances.clear()
    calls = []
    def fake(u, **k):
        calls.append(u)
        return _Resp(200, {"balances": [{"asset_type": "native", "balance": "10000"}]})
    monkeypatch.setattr(wallets.requests, "get", fake)
    assert client.post(url, headers=hdr("wal-d")).status_code == 404          # not their node
    r = client.post(url, headers=hdr("wal-c"))
    assert r.status_code == 200 and r.json()["xlm"] == 10000 and any("friendbot" in c for c in calls)
    assert client.post(url, headers=hdr("wal-c")).status_code == 429          # one try a minute
    from backend import app as appmod
    appmod._last_topup.clear()
    monkeypatch.setattr(wallets.requests, "get", lambda *a, **k: _Resp(500))
    assert client.post(url, headers=hdr("wal-c")).status_code == 502          # friendbot refused: say so, do not pretend


def test_team_invites_roles_and_isolation(client):
    own, adm, view, out = "team-owner", "team-admin", "team-viewer", "team-outsider"
    me = client.get("/v1/me", headers=hdr(own)).json()
    assert me["role"] == "owner"
    ia = client.post("/v1/invites", headers=hdr(own), json={"role": "admin"}).json()
    iv = client.post("/v1/invites", headers=hdr(own), json={"role": "viewer"}).json()
    assert client.post("/v1/invites", headers=hdr(own), json={"role": "boss"}).status_code == 422
    for who, inv in ((adm, ia), (view, iv)):
        client.get("/v1/me", headers=hdr(who))                                 # first login makes their own empty tenant
        client.post("/v1/enrollment-tokens", headers=hdr(who))                 # ...and a token hangs off it: Postgres refuses to delete that tenant under it
        assert client.post("/v1/invites/accept", headers=hdr(who), json={"token": inv["token"]}).json()["tenant"] == me["tenant"]["id"]
        assert client.post("/v1/invites/accept", headers=hdr(who), json={"token": inv["token"]}).status_code in (403, 404, 409)   # single use (a viewer is refused earlier, writes are blocked)
    assert {m["id"]: m["role"] for m in client.get("/v1/members", headers=hdr(view)).json()} == {"dev:" + own: "owner", "dev:" + adm: "admin", "dev:" + view: "viewer"}
    assert client.get("/v1/nodes", headers=hdr(view)).status_code == 200
    assert client.post("/v1/enrollment-tokens", headers=hdr(view)).status_code == 403
    assert client.post("/v1/invites", headers=hdr(view), json={"role": "viewer"}).status_code == 403
    assert client.post("/v1/enrollment-tokens", headers=hdr(adm)).status_code == 200
    assert client.post("/v1/invites", headers=hdr(adm), json={"role": "owner"}).status_code == 403
    assert client.patch("/v1/members/dev:" + view, headers=hdr(adm), json={"role": "admin"}).status_code == 403
    assert client.patch("/v1/tenant", headers=hdr(adm), json={"sharing": True}).status_code == 403
    assert client.patch("/v1/members/dev:" + own, headers=hdr(own), json={"role": "viewer"}).status_code == 409   # last owner
    assert client.delete("/v1/members/dev:" + own, headers=hdr(own)).status_code == 409
    assert client.patch("/v1/members/dev:" + view, headers=hdr(own), json={"role": "admin"}).json()["role"] == "admin"
    assert client.delete("/v1/members/dev:" + view, headers=hdr(own)).json() == {"ok": True}
    assert client.get("/v1/me", headers=hdr(view)).json()["tenant"]["id"] != me["tenant"]["id"]    # fresh tenant of their own
    actions = {a["action"] for a in client.get("/v1/audit", headers=hdr(own)).json()}
    assert {"invite.create", "invite.accept", "member.role", "member.remove"} <= actions
    inv = client.post("/v1/invites", headers=hdr(own), json={"role": "viewer"}).json()
    assert client.delete(f"/v1/invites/{inv['id']}", headers=hdr(own)).json() == {"ok": True}
    client.get("/v1/me", headers=hdr(out))
    assert client.post("/v1/invites/accept", headers=hdr(out), json={"token": inv["token"]}).status_code == 404   # revoked
    assert client.delete(f"/v1/invites/{ia['id']}", headers=hdr(out)).status_code == 404
