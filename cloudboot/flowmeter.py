"""Bidirectional flow meter producing the exact feature set in ai/data_v2.FEATURES from raw packets.

Conventions follow CIC-DDoS2019 (CICFlowMeter): times in microseconds, lengths are L4 payload bytes,
fwd = direction of the flow's first packet, std is the sample std, empty stats are 0.

Memory is bounded: statistics are running accumulators (O(1) per flow however many packets it has), and at most
`max_flows` flows are tracked. tests/ref_flowmeter.py is the original list-based version; the tests prove both give the same features.
"""
import math
import time
from typing import Dict, List, Optional, Tuple

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
_FLAGS = (("fin", FIN), ("syn", SYN), ("rst", RST), ("psh", PSH), ("ack", ACK), ("urg", URG))


class _Acc:
    """Running count / sum / mean / sample variance (Welford) / max / min."""
    __slots__ = ("n", "total", "mean", "m2", "mx", "mn")

    def __init__(self):
        self.n, self.total, self.mean, self.m2, self.mx, self.mn = 0, 0.0, 0.0, 0.0, 0.0, 0.0

    def add(self, x: float):
        self.n += 1
        self.total += x
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)
        if self.n == 1 or x > self.mx:
            self.mx = x
        if self.n == 1 or x < self.mn:
            self.mn = x

    def stats(self) -> Tuple[float, float, float, float]:
        """mean, std (sample), max, min; zeros when empty."""
        if not self.n:
            return 0.0, 0.0, 0.0, 0.0
        return self.mean, (math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0), self.mx, self.mn


class Flow:
    __slots__ = ("src", "dst", "sport", "dport", "proto", "start", "last", "fwd_len", "bwd_len", "all_len",
                 "fwd_iat", "bwd_iat", "all_iat", "last_fwd", "last_bwd", "flags", "fwd_psh", "closed")

    def __init__(self, src: str, dst: str, sport: int, dport: int, proto: int, start: float, last: float):
        self.src, self.dst, self.sport, self.dport, self.proto, self.start, self.last = src, dst, sport, dport, proto, start, last
        self.fwd_len, self.bwd_len, self.all_len = _Acc(), _Acc(), _Acc()
        self.fwd_iat, self.bwd_iat, self.all_iat = _Acc(), _Acc(), _Acc()
        self.last_fwd = self.last_bwd = None
        self.flags = dict(fin=0, syn=0, rst=0, psh=0, ack=0, urg=0)
        self.fwd_psh = 0
        self.closed = False

    def add(self, ts_us: float, size: int, fwd: bool, flags: int = 0):
        if self.all_len.n:
            self.all_iat.add(ts_us - self.last)            # `last` is the previous packet's timestamp
        (self.fwd_len if fwd else self.bwd_len).add(size)
        self.all_len.add(size)
        if fwd:
            if self.last_fwd is not None:
                self.fwd_iat.add(ts_us - self.last_fwd)
            self.last_fwd = ts_us
        else:
            if self.last_bwd is not None:
                self.bwd_iat.add(ts_us - self.last_bwd)
            self.last_bwd = ts_us
        self.last = ts_us
        if flags:
            for k, bit in _FLAGS:
                if flags & bit:
                    self.flags[k] += 1
            if fwd and flags & PSH:
                self.fwd_psh += 1
            if flags & (FIN | RST):
                self.closed = True

    def features(self) -> Dict[str, float]:
        nf, nb = self.fwd_len.n, self.bwd_len.n
        n = nf + nb
        dur = max(self.last - self.start, 0.0)  # us
        sec = dur / 1e6
        fm, fs, fx, fn = self.fwd_len.stats()
        bm, bs, bx, bn = self.bwd_len.stats()
        pm, ps, px, pn = self.all_len.stats()
        aim, ais, aix, ain = self.all_iat.stats()
        fim, fis, fix, fin_ = self.fwd_iat.stats()
        bim, bis, bix, bin_ = self.bwd_iat.stats()
        ft, bt = self.fwd_len.total, self.bwd_len.total

        def rate(x):
            return x / sec if sec > 0 else 0.0

        return {
            "Flow Duration": dur, "Total Fwd Packets": nf, "Total Backward Packets": nb,
            "Fwd Packets Length Total": ft, "Bwd Packets Length Total": bt,
            "Fwd Packet Length Max": fx, "Fwd Packet Length Min": fn, "Fwd Packet Length Mean": fm, "Fwd Packet Length Std": fs,
            "Bwd Packet Length Max": bx, "Bwd Packet Length Min": bn, "Bwd Packet Length Mean": bm, "Bwd Packet Length Std": bs,
            "Flow Bytes/s": rate(ft + bt), "Flow Packets/s": rate(n),
            "Flow IAT Mean": aim, "Flow IAT Std": ais, "Flow IAT Max": aix, "Flow IAT Min": ain,
            "Fwd IAT Total": self.fwd_iat.total, "Fwd IAT Mean": fim, "Fwd IAT Std": fis, "Fwd IAT Max": fix, "Fwd IAT Min": fin_,
            "Bwd IAT Total": self.bwd_iat.total, "Bwd IAT Mean": bim, "Bwd IAT Std": bis, "Bwd IAT Max": bix, "Bwd IAT Min": bin_,
            "Fwd PSH Flags": self.fwd_psh,
            "Fwd Packets/s": rate(nf), "Bwd Packets/s": rate(nb),
            "Packet Length Min": pn, "Packet Length Max": px, "Packet Length Mean": pm, "Packet Length Std": ps,
            "FIN Flag Count": self.flags["fin"], "SYN Flag Count": self.flags["syn"], "RST Flag Count": self.flags["rst"],
            "PSH Flag Count": self.flags["psh"], "ACK Flag Count": self.flags["ack"], "URG Flag Count": self.flags["urg"],
            "Down/Up Ratio": (nb // nf) if nf else 0,
            "Avg Fwd Segment Size": fm, "Avg Bwd Segment Size": bm,
        }


class FlowMeter:
    """Feed packets with add(); call expire() periodically to collect finished flows.

    A flow ends on FIN/RST, after `idle` seconds of silence, or is cut after `max_active` seconds
    (so a long-running flood is scored while it is still happening, not only after it ends).
    At most `max_flows` flows are tracked: packets that would start a flow beyond the cap are counted in `rejected`
    (a port scan or spoofed-source flood cannot grow the table without limit).
    """

    def __init__(self, idle: float = 3.0, max_active: float = 5.0, max_flows: int = 50_000):
        self.flows: Dict[tuple, Flow] = {}
        self.idle, self.max_active, self.max_flows = idle, max_active, max_flows
        self.rejected = 0

    def add(self, src, dst, sport, dport, proto, size, flags=0, ts: Optional[float] = None):
        ts_us = (ts if ts is not None else time.time()) * 1e6
        f = self.flows.get((src, dst, sport, dport, proto))
        if f is not None:
            f.add(ts_us, size, True, flags)
            return
        f = self.flows.get((dst, src, dport, sport, proto))
        if f is not None:
            f.add(ts_us, size, False, flags)
        elif len(self.flows) >= self.max_flows:
            self.rejected += 1
        else:
            f = Flow(src, dst, sport, dport, proto, ts_us, ts_us)
            f.add(ts_us, size, True, flags)
            self.flows[(src, dst, sport, dport, proto)] = f

    def expire(self, now: Optional[float] = None) -> List[Flow]:
        now_us = (now if now is not None else time.time()) * 1e6
        done = []
        for k, f in list(self.flows.items()):
            if f.closed or now_us - f.last > self.idle * 1e6 or now_us - f.start > self.max_active * 1e6:
                done.append(self.flows.pop(k))
        return done


if __name__ == "__main__":  # self-check: known packets -> known features
    fm = FlowMeter()
    t = 100.0
    fm.add("a", "b", 1, 2, 6, 100, SYN, t)
    fm.add("b", "a", 2, 1, 6, 300, SYN | ACK, t + 0.001)
    fm.add("a", "b", 1, 2, 6, 200, ACK | PSH, t + 0.003)
    (f,) = fm.expire(t + 100)
    x = f.features()
    assert x["Total Fwd Packets"] == 2 and x["Total Backward Packets"] == 1
    assert x["Fwd Packets Length Total"] == 300 and x["Bwd Packets Length Total"] == 300
    assert abs(x["Flow Duration"] - 3000) < 1e-3
    assert abs(x["Flow IAT Mean"] - 1500) < 1e-3 and abs(x["Fwd IAT Total"] - 3000) < 1e-3
    assert x["SYN Flag Count"] == 2 and x["ACK Flag Count"] == 2 and x["Fwd PSH Flags"] == 1
    assert abs(x["Fwd Packet Length Std"] - 70.7106781) < 1e-4 and x["Down/Up Ratio"] == 0
    assert abs(x["Flow Packets/s"] - 1000) < 1e-6
    from ai.data_v2 import FEATURES
    assert set(FEATURES) == set(x), set(FEATURES) ^ set(x)
    print("flowmeter ok")
