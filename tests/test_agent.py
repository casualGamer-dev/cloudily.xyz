"""Agent behaviour that must not break: signed commands, no IPs in telemetry, sharing is opt-in, never block ourselves."""
import asyncio
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from stellar_sdk import Keypair  # noqa: E402

from cloudboot import agent  # noqa: E402
from cloudboot import sensor  # noqa: E402
from cloudboot.detector import Detector  # noqa: E402
from threatshare.defense import LocalDefense  # noqa: E402


def setup_module(_):
    agent.detector = Detector()
    agent.replay = sensor.Replay()
    agent.defense = LocalDefense(enable_firewall=False)
    agent.learn_lock = asyncio.Lock()
    agent.AGENT = {"node_id": "n1", "name": "t", "backend_url": "http://x", "api_key": "k", "address": "G"}
    agent.apply_config({"share_threats": False, "share_events": False, "enforce": False, "malicious_threshold": 0.5})


def signed(platform: Keypair, **over):
    c = {"id": "c1", "kind": "unblock", "params": {"ip": "203.0.113.9"}, "expires": int(time.time()) + 60}
    c.update(over)
    msg = f"{c['id']}:n1:{c['kind']}:{json.dumps(c['params'], sort_keys=True, separators=(',', ':'))}:{c['expires']}"
    c["signature"] = platform.sign(msg.encode()).hex()
    return c


def test_commands_must_be_signed_by_the_pinned_platform_key_and_fresh():
    platform = Keypair.random()
    agent.AGENT["platform_pubkey"] = platform.public_key
    good = signed(platform)
    assert agent._verify_command(good)
    assert not agent._verify_command({**good, "params": {"ip": "8.8.4.4"}})                          # tampered
    assert not agent._verify_command(signed(Keypair.random()))                                        # someone else's key
    assert not agent._verify_command(signed(platform, expires=int(time.time()) - 1))                  # expired
    assert not agent._verify_command({**good, "id": "other"})                                         # replayed under another id


def test_telemetry_status_has_counts_only():
    s = agent.status_dict()
    assert set(s) <= {"version", "mode", "uptime_sec", "stats", "model", "chain", "cpu", "ram_percent", "blocked_count",
                      "pending_count", "outbox_count", "agent_version"}
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", json.dumps(s))   # no IP addresses anywhere
    assert s["mode"] == "dry-run"


def test_enforcement_only_when_the_dashboard_says_so():
    assert agent.mode() == "dry-run"
    agent.apply_config({"enforce": True})
    assert agent.defense.enable_firewall is True and agent.mode() == "enforce"
    agent.apply_config({"enforce": False})
    assert agent.mode() == "dry-run"


def test_nothing_is_published_or_stored_unless_sharing_is_on():
    agent.apply_config({"share_threats": False, "share_events": False})
    agent.chain = object()      # a chain exists, but the tenant has not opted in
    agent.published.clear(); agent.hits.clear(); agent.outgoing.clear()
    ip = "203.0.113.77"

    async def go():
        for f in agent.replay.flows(True, 40, "Syn"):
            await agent.handle_flow(ip, f)
        await asyncio.sleep(0.05)

    asyncio.run(go())
    assert agent.hits[ip] >= 2 and ip not in agent.published     # detected (and locally blocked) but not published
    assert len(agent.outgoing) == 0                              # events with IPs not queued for the platform
    agent.chain = None


def test_never_blocks_itself_or_private_ranges():
    for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.9", "8.8.8.8", "1.1.1.1", "not-an-ip"):
        assert agent.allowed(ip), ip
    assert not agent.allowed("203.0.113.9")
