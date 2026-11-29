"""Capture path: the struct parser agrees with scapy, the streaming flow meter agrees with the original list-based one,
and every buffer is bounded."""
import queue
import random
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Dot1Q, Ether

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import ref_flowmeter  # noqa: E402
from cloudboot import flowmeter  # noqa: E402
from cloudboot.sensor import Capture, parse_frame  # noqa: E402


def ETH():
    return Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")


def frame(pkt) -> bytes:
    return bytes(ETH() / pkt)


def test_parse_tcp_with_options_and_payload():
    p = parse_frame(frame(IP(src="203.0.113.5", dst="198.51.100.9") / TCP(sport=4444, dport=443, flags="SA", options=[("MSS", 1460), ("NOP", None)]) / (b"x" * 37)))
    assert p == ("203.0.113.5", "198.51.100.9", 4444, 443, 6, 37, 0x12)


def test_parse_udp_and_vlan_and_ethernet_padding():
    assert parse_frame(frame(IP(src="1.2.3.4", dst="5.6.7.8") / UDP(sport=53, dport=999) / (b"y" * 100))) == ("1.2.3.4", "5.6.7.8", 53, 999, 17, 100, 0)
    vlan = bytes(ETH() / Dot1Q(vlan=7) / IP(src="1.2.3.4", dst="5.6.7.8") / UDP(sport=1, dport=2))
    assert parse_frame(vlan)[:5] == ("1.2.3.4", "5.6.7.8", 1, 2, 17)
    padded = frame(IP(src="1.2.3.4", dst="5.6.7.8") / TCP(sport=1, dport=2, flags="A")) + b"\0" * 6   # NIC padding after the IP packet
    assert parse_frame(padded)[5] == 0                                                                 # not counted as payload


def test_parse_ignores_what_the_flow_meter_cannot_use():
    assert parse_frame(frame(IP() / ICMP())) is None
    assert parse_frame(bytes(ETH() / IPv6(src="::1", dst="::2") / TCP())) is None
    assert parse_frame(frame(IP(frag=5, flags=0, proto=17) / (b"z" * 40))) is None                      # non-first fragment: no L4 header
    good = frame(IP(src="1.2.3.4", dst="5.6.7.8") / TCP())
    assert all(parse_frame(good[:n]) is None for n in (0, 10, 20, 40))                                   # truncated
    assert parse_frame(b"") is None


def test_parser_matches_scapy_on_random_packets():
    rng = random.Random(3)
    for _ in range(300):
        l4 = TCP(sport=rng.randint(1, 65535), dport=rng.randint(1, 65535), flags=rng.randint(0, 0x3F)) if rng.random() < .5 \
            else UDP(sport=rng.randint(1, 65535), dport=rng.randint(1, 65535))
        pl = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 300)))
        ip = IP(src=".".join(str(rng.randint(1, 254)) for _ in range(4)), dst="10.0.0.1")
        pkt = ip / l4 / pl
        got = parse_frame(frame(pkt))
        s = IP(bytes(pkt))
        want = (s.src, s.dst, s[l4.__class__].sport, s[l4.__class__].dport, s.proto, len(pl), int(l4.flags) & 0x3F if isinstance(l4, TCP) else 0)
        assert got == want


def test_streaming_meter_equals_reference_meter():
    rng, new, old, t = random.Random(11), flowmeter.FlowMeter(), ref_flowmeter.FlowMeter(), 1000.0
    keys = [(f"10.0.0.{i}", f"10.1.0.{i}", 1000 + i, 80, rng.choice((6, 17))) for i in range(40)]
    for _ in range(4000):
        s, d, sp, dp, pr = rng.choice(keys)
        if rng.random() < .4:
            s, d, sp, dp = d, s, dp, sp
        t += rng.random() * 0.01
        args = (s, d, sp, dp, pr, rng.choice((0, 40, 60, 512, 1400, rng.randint(0, 1500))), rng.choice((0, 0x02, 0x10, 0x18, 0x11, 0x04)) if pr == 6 else 0, t)
        new.add(*args); old.add(*args)
    a = {(f.src, f.dst, f.sport): f.features() for f in new.expire(t + 100)}
    b = {(f.src, f.dst, f.sport): f.features() for f in old.expire(t + 100)}
    assert a.keys() == b.keys() and len(a) == 40
    for k in a:
        for name in a[k]:
            assert a[k][name] == pytest.approx(b[k][name], rel=1e-9, abs=1e-6), (k, name)


def test_flow_table_is_capped():
    m = flowmeter.FlowMeter(max_flows=10)
    for i in range(100):
        m.add(f"9.9.9.{i}", "1.1.1.1", 1000 + i, 80, 6, 0, 0x02, 1.0)
    assert len(m.flows) == 10 and m.rejected == 90
    m.add("9.9.9.0", "1.1.1.1", 1000, 80, 6, 5, 0x10, 1.1)           # an already-tracked flow still updates
    assert m.rejected == 90 and m.flows[("9.9.9.0", "1.1.1.1", 1000, 80, 6)].fwd_len.n == 2


def test_finished_flow_queue_is_bounded_and_counts_drops():
    cap = Capture()
    cap.out = queue.Queue(maxsize=3)
    for i in range(10):
        cap._add("9.9.9.9", "1.1.1.1", 2000 + i, 80, 6, 0, 0x02, 1.0)
    cap._flush(now=100.0)
    st = cap.stats()
    assert st["pending_flows"] == 3 and st["flows_dropped"] == 7 and st["active_flows"] == 0
    assert len(cap.drain(100)) == 3


def test_flow_memory_does_not_grow_with_packets():
    f = flowmeter.Flow("a", "b", 1, 2, 6, 0.0, 0.0)
    for i in range(200_000):
        f.add(float(i), 100, i % 2 == 0, 0x10)
    assert f.features()["Total Fwd Packets"] == 100_000 and not hasattr(f, "__dict__")   # __slots__, accumulators only
