"""REFERENCE ONLY: the original list-based flow meter; tests/test_capture.py checks the streaming cloudboot/flowmeter.py against it."""
import math
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def _stats(v: List[float]) -> Tuple[float, float, float, float]:
    """mean, std (sample), max, min; zeros when empty."""
    if not v:
        return 0.0, 0.0, 0.0, 0.0
    m = sum(v) / len(v)
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / (len(v) - 1)) if len(v) > 1 else 0.0
    return m, sd, max(v), min(v)


def _iat(ts: List[float]) -> List[float]:
    return [b - a for a, b in zip(ts, ts[1:])]


@dataclass
class Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    start: float
    last: float
    fwd_len: List[int] = field(default_factory=list)
    bwd_len: List[int] = field(default_factory=list)
    fwd_ts: List[float] = field(default_factory=list)
    bwd_ts: List[float] = field(default_factory=list)
    all_ts: List[float] = field(default_factory=list)
    flags: Dict[str, int] = field(default_factory=lambda: dict(fin=0, syn=0, rst=0, psh=0, ack=0, urg=0))
    fwd_psh: int = 0
    closed: bool = False

    def add(self, ts_us: float, size: int, fwd: bool, flags: int = 0):
        (self.fwd_len if fwd else self.bwd_len).append(size)
        (self.fwd_ts if fwd else self.bwd_ts).append(ts_us)
        self.all_ts.append(ts_us)
        self.last = ts_us
        for k, bit in (("fin", FIN), ("syn", SYN), ("rst", RST), ("psh", PSH), ("ack", ACK), ("urg", URG)):
            if flags & bit:
                self.flags[k] += 1
        if fwd and flags & PSH:
            self.fwd_psh += 1
        if flags & (FIN | RST):
            self.closed = True

    def features(self) -> Dict[str, float]:
        nf, nb = len(self.fwd_len), len(self.bwd_len)
        n = nf + nb
        dur = max(self.last - self.start, 0.0)  # us
        sec = dur / 1e6
        fm, fs, fx, fn = _stats(self.fwd_len)
        bm, bs, bx, bn = _stats(self.bwd_len)
        pm, ps, px, pn = _stats(self.fwd_len + self.bwd_len)
        fi, bi, ai = _iat(self.fwd_ts), _iat(self.bwd_ts), _iat(self.all_ts)
        aim, ais, aix, ain = _stats(ai)
        fim, fis, fix, fin_ = _stats(fi)
        bim, bis, bix, bin_ = _stats(bi)
        ft, bt = float(sum(self.fwd_len)), float(sum(self.bwd_len))

        def rate(x):
            return x / sec if sec > 0 else 0.0

        return {
            "Flow Duration": dur, "Total Fwd Packets": nf, "Total Backward Packets": nb,
            "Fwd Packets Length Total": ft, "Bwd Packets Length Total": bt,
            "Fwd Packet Length Max": fx, "Fwd Packet Length Min": fn, "Fwd Packet Length Mean": fm, "Fwd Packet Length Std": fs,
            "Bwd Packet Length Max": bx, "Bwd Packet Length Min": bn, "Bwd Packet Length Mean": bm, "Bwd Packet Length Std": bs,
            "Flow Bytes/s": rate(ft + bt), "Flow Packets/s": rate(n),
            "Flow IAT Mean": aim, "Flow IAT Std": ais, "Flow IAT Max": aix, "Flow IAT Min": ain,
            "Fwd IAT Total": sum(fi), "Fwd IAT Mean": fim, "Fwd IAT Std": fis, "Fwd IAT Max": fix, "Fwd IAT Min": fin_,
            "Bwd IAT Total": sum(bi), "Bwd IAT Mean": bim, "Bwd IAT Std": bis, "Bwd IAT Max": bix, "Bwd IAT Min": bin_,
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
    """

    def __init__(self, idle: float = 3.0, max_active: float = 5.0):
        self.flows: Dict[tuple, Flow] = {}
        self.idle, self.max_active = idle, max_active

    def add(self, src, dst, sport, dport, proto, size, flags=0, ts: Optional[float] = None):
        ts_us = (ts if ts is not None else time.time()) * 1e6
        k, rk = (src, dst, sport, dport, proto), (dst, src, dport, sport, proto)
        if k in self.flows:
            self.flows[k].add(ts_us, size, True, flags)
        elif rk in self.flows:
            self.flows[rk].add(ts_us, size, False, flags)
        else:
            f = Flow(src, dst, sport, dport, proto, ts_us, ts_us)
            f.add(ts_us, size, True, flags)
            self.flows[k] = f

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
