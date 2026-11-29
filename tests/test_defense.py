"""Firewall layer: what we ask the OS to do. subprocess is faked, so this runs anywhere; tests/ docker runs prove it on a real kernel."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threatshare import defense  # noqa: E402


class FakeRun:
    def __init__(self, stdout="", rc=0, stderr=""):
        self.calls, self.stdout, self.rc, self.stderr = [], stdout, rc, stderr

    def __call__(self, cmd, input=None, **kw):
        self.calls.append((list(cmd), input))
        return subprocess.CompletedProcess(cmd, self.rc, self.stdout, self.stderr)


def make(backend, monkeypatch, tmp_path, **fake):
    monkeypatch.setenv("MITIGATIONS_PATH", str(tmp_path / "m.log"))
    f = FakeRun(**fake)
    monkeypatch.setattr(defense.subprocess, "run", f)
    d = defense.LocalDefense(enable_firewall=True)
    d.platform, d.linux_firewall_backend = "Linux", backend
    d.mitigations_log = str(tmp_path / "m.log")
    f.calls.clear()
    return d, f


def nft_stdin(f):
    return [i for _, i in f.calls if i]


def test_nft_batch_is_one_transaction_for_all_addresses(monkeypatch, tmp_path):
    d, f = make("nftables", monkeypatch, tmp_path, stdout="chain input { ip saddr @blocklist drop }")
    ips = [f"198.18.0.{i}" for i in range(1, 201)]
    d.apply_threat_indicators(ips + ips[:50] + ["not-an-ip", "1.2.3.999"])      # duplicates and junk are dropped
    adds = [i for i in nft_stdin(f) if i.startswith("add element")]
    assert len(adds) == 1 and all(ip in adds[0] for ip in ips) and adds[0].count(",") == 199
    assert set(d.active_rules) == set(ips) and d.active_rules[ips[0]]["rule_id"] == f"nftables_set_{ips[0]}"
    n = len(f.calls)
    d.apply_threat_indicators(ips[:10])                                         # already active: nothing is run
    assert len(f.calls) == n


def test_nft_setup_happens_once_and_creates_set_and_hook(monkeypatch, tmp_path):
    d, f = make("nftables", monkeypatch, tmp_path, stdout="")                   # empty chain listing: the drop rule is added
    d.apply_threat_indicators(["198.18.0.1"]); d.apply_threat_indicators(["198.18.0.2"])
    setup = [i for i in nft_stdin(f) if "add table ip cloudily" in i]
    assert len(setup) == 1 and "type ipv4_addr" in setup[0] and "hook input" in setup[0]
    assert sum(1 for c, _ in f.calls if c[:3] == ["nft", "add", "rule"]) == 1


def test_nft_batch_rejected_retries_one_by_one(monkeypatch, tmp_path):
    d, f = make("nftables", monkeypatch, tmp_path, stdout="@blocklist")
    real = f.__call__

    def picky(cmd, input=None, **kw):
        r = real(cmd, input, **kw)
        if input and input.startswith("add element") and ("1.2.3.4/99" in input) and "," in input:
            r.returncode, r.stderr = 1, "Error: bad prefix"
        elif input and input.startswith("add element") and "1.2.3.4/99" in input:
            r.returncode, r.stderr = 1, "Error: bad prefix"
        return r
    monkeypatch.setattr(defense.subprocess, "run", picky)
    d.apply_threat_indicators(["198.18.0.1", "1.2.3.4/99", "198.18.0.2"])
    assert set(d.active_rules) == {"198.18.0.1", "198.18.0.2"}                  # the bad element is isolated, the rest are applied


def test_nft_revoke_deletes_the_set_element(monkeypatch, tmp_path):
    d, f = make("nftables", monkeypatch, tmp_path, stdout="@blocklist")
    d.apply_threat_indicators(["198.18.0.7"]); f.calls.clear()
    assert d.revoke_rule("198.18.0.7") and "198.18.0.7" not in d.active_rules
    assert f.calls[-1][0][-7:] == ["nft", "delete", "element", "ip", "cloudily", "blocklist", "{ 198.18.0.7 }"]


def test_clear_all_flushes_the_set_in_one_call(monkeypatch, tmp_path):
    d, f = make("nftables", monkeypatch, tmp_path, stdout="@blocklist")
    d.apply_threat_indicators([f"198.18.1.{i}" for i in range(1, 51)]); f.calls.clear()
    assert d.clear_all_rules() == 50 and not d.active_rules
    assert [c for c, _ in f.calls] == [["nft", "flush", "set", "ip", "cloudily", "blocklist"]]


def test_iptables_batch_is_one_restore_call(monkeypatch, tmp_path):
    d, f = make("iptables", monkeypatch, tmp_path)
    d.apply_threat_indicators(["198.18.0.1", "198.18.0.2", "198.18.0.3"])
    (cmd, script), = f.calls
    assert cmd[-2:] == ["iptables-restore", "--noflush"]
    assert script == "*filter\n-I INPUT -s 198.18.0.1 -j DROP\n-I INPUT -s 198.18.0.2 -j DROP\n-I INPUT -s 198.18.0.3 -j DROP\nCOMMIT\n"
    assert d.active_rules["198.18.0.2"]["rule_id"] == "iptables_drop_198.18.0.2"


def test_failed_firewall_call_tracks_nothing(monkeypatch, tmp_path):
    d, f = make("iptables", monkeypatch, tmp_path, rc=1, stderr="Permission denied")
    d.apply_threat_indicators(["198.18.0.1"])
    assert d.active_rules == {}


def test_dry_run_runs_nothing(monkeypatch, tmp_path):
    d, f = make("nftables", monkeypatch, tmp_path)
    d.enable_firewall = False
    d.apply_threat_indicators(["198.18.0.1"])
    assert f.calls == [] and "198.18.0.1" in d.active_rules
