"""Traffic sources.

Replay: real CIC-DDoS2019 flows (models/replay_sample.npz), works anywhere, ideal for demos and tests.
Capture: live packets (raw socket on Linux, scapy elsewhere) -> FlowMeter -> features (needs root on Linux, Npcap on Windows).
"""
import logging
import os
import queue
import random
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np

from cloudboot.flowmeter import FlowMeter

log = logging.getLogger("cloudboot.sensor")
REPLAY = Path(__file__).resolve().parent.parent / "models" / "replay_sample.npz"


class Replay:
    def __init__(self):
        z = np.load(REPLAY, allow_pickle=False)
        self.X, self.y, self.family = z["X"], z["y"], z["family"]
        self.features = [str(f) for f in z["features"]]

    def families(self) -> List[str]:
        return sorted(set(self.family[self.y == 1]))

    def flows(self, malicious: bool, n: int = 1, family: Optional[str] = None) -> List[Dict[str, float]]:
        mask = self.y == int(malicious)
        if family and malicious:
            mask &= self.family == family
        idx = np.where(mask)[0]
        pick = np.random.choice(idx, n, replace=len(idx) < n)
        return [dict(zip(self.features, map(float, self.X[i])), family=str(self.family[i])) for i in pick]


def random_ip(attacker: bool) -> str:
    # TEST-NET-3 for attackers, TEST-NET-2 for benign clients (documentation ranges, never routable)
    return "203.0.113.%d" % random.randint(2, 250) if attacker else "198.51.100.%d" % random.randint(2, 250)


def parse_frame(buf: bytes):
    """Ethernet frame -> (src, dst, sport, dport, proto, l4_payload_len, tcp_flags) for IPv4 TCP/UDP, else None.
    Plain struct-style parsing: ~160x cheaper per packet than scapy dissection. Only the first ~100 bytes are read,
    so the capture socket can truncate each frame (SNAPLEN)."""
    n = len(buf)
    off, et = 14, (buf[12] << 8 | buf[13]) if n >= 14 else 0
    while et in (0x8100, 0x88A8) and n >= off + 4:          # 802.1Q / QinQ tags
        et, off = buf[off + 2] << 8 | buf[off + 3], off + 4
    if et != 0x0800 or n < off + 20 or buf[off] >> 4 != 4:
        return None
    ihl = (buf[off] & 15) * 4
    l4 = off + ihl
    proto = buf[off + 9]
    if ihl < 20 or (buf[off + 6] & 0x1F) << 8 | buf[off + 7] or proto not in (6, 17):   # non-first fragments carry no L4 header
        return None
    total = buf[off + 2] << 8 | buf[off + 3]
    if proto == 6:
        if n < l4 + 20:
            return None
        payload, flags = total - ihl - (buf[l4 + 12] >> 4) * 4, buf[l4 + 13] & 0x3F
    else:
        if n < l4 + 8:
            return None
        payload, flags = total - ihl - 8, 0
    return (socket.inet_ntoa(buf[off + 12:off + 16]), socket.inet_ntoa(buf[off + 16:off + 20]),
            buf[l4] << 8 | buf[l4 + 1], buf[l4 + 2] << 8 | buf[l4 + 3], proto, max(payload, 0), flags)


class Capture:
    """Sniffs packets, aggregates to flows, yields (src_ip, features) for finished flows via .out.

    Linux: a raw AF_PACKET socket and parse_frame (stdlib only, root/CAP_NET_RAW). Elsewhere: scapy (needs Npcap on Windows).
    Everything is bounded: the flow table (CAPTURE_MAX_FLOWS), the finished-flow queue (CAPTURE_MAX_PENDING; overflow is dropped
    and counted), and per-flow memory (O(1)). stats() reports what was dropped so overload is visible, not silent."""
    SNAPLEN = 160

    def __init__(self, iface: Optional[str] = None):
        self.iface = iface
        self.meter = FlowMeter(max_flows=int(os.getenv("CAPTURE_MAX_FLOWS", "50000")))
        self.out: "queue.Queue" = queue.Queue(maxsize=int(os.getenv("CAPTURE_MAX_PENDING", "5000")))
        self.lock = threading.Lock()
        self.running = False
        self.sock = None
        self.packets = self.flows_dropped = self.kernel_drops = 0

    def _add(self, src, dst, sport, dport, proto, payload, flags, ts):
        with self.lock:
            self.meter.add(src, dst, sport, dport, proto, payload, flags, ts)

    def _on_packet(self, pkt):   # scapy path (non-Linux) and the self-check below
        from scapy.layers.inet import IP, TCP, UDP
        if IP not in pkt:
            return
        ip = pkt[IP]
        l4 = pkt[TCP] if TCP in pkt else pkt[UDP] if UDP in pkt else None
        if l4 is None:
            return
        self.packets += 1
        self._add(ip.src, ip.dst, l4.sport, l4.dport, ip.proto, len(bytes(l4.payload)), int(l4.flags) & 0x3F if TCP in pkt else 0, float(pkt.time))

    def _rx(self):
        s = self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))   # ETH_P_ALL
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        except OSError:
            pass
        if self.iface:
            s.bind((self.iface, 0))
        s.settimeout(0.5)
        while self.running:
            try:
                buf, addr = s.recvfrom(self.SNAPLEN)
            except socket.timeout:
                continue
            except OSError as e:
                log.error("capture socket: %s", e)
                time.sleep(1)
                continue
            if addr[0] == "lo" and addr[2] == socket.PACKET_OUTGOING:
                continue   # the kernel shows every loopback packet twice (sent + received); count the received copy only
            self.packets += 1
            p = parse_frame(buf)
            if p:
                self._add(*p, time.time())

    def _flush(self, now: float = None):
        with self.lock:
            done = self.meter.expire(now)
        for f in done:
            try:
                self.out.put_nowait((f.src, f.features()))
            except queue.Full:
                self.flows_dropped += 1

    def _reaper(self):
        while self.running:
            time.sleep(1)
            self._flush()

    def drain(self, n: int = 256) -> list:
        """Up to n finished (src_ip, features) flows, without blocking."""
        out = []
        try:
            while len(out) < n:
                out.append(self.out.get_nowait())
        except queue.Empty:
            pass
        return out

    def stats(self) -> Dict[str, int]:
        if self.sock is not None:
            try:   # PACKET_STATISTICS: packets the kernel had to drop because we were too slow (counters reset on read)
                self.kernel_drops += struct.unpack("II", self.sock.getsockopt(263, 6, 8))[1]
            except (OSError, struct.error):
                pass
        return {"packets": self.packets, "kernel_drops": self.kernel_drops, "flows_dropped": self.flows_dropped,
                "flows_rejected": self.meter.rejected, "active_flows": len(self.meter.flows), "pending_flows": self.out.qsize()}

    def start(self):
        self.running = True
        threading.Thread(target=self._reaper, daemon=True).start()
        if hasattr(socket, "AF_PACKET"):
            threading.Thread(target=self._rx, daemon=True).start()
        else:
            from scapy.all import sniff
            threading.Thread(target=lambda: sniff(prn=self._on_packet, store=False, iface=self.iface,
                                                  stop_filter=lambda _: not self.running), daemon=True).start()
        log.info("capture started on %s", self.iface or "all interfaces")

    def stop(self):
        self.running = False


if __name__ == "__main__":  # self-check: synthetic packets through the real Capture -> FlowMeter -> queue path,
    # no sniff()/interface/root/Npcap needed. Doesn't (can't) cover real attacker traffic on a live NIC;
    # it covers the integration glue that was previously never run at all.
    from scapy.layers.inet import IP, TCP

    cap = Capture()
    t = 1000.0
    for i in range(20):
        flags = "S" if i % 4 else "A"
        pkt = IP(src="203.0.113.50", dst="198.51.100.9") / TCP(sport=4444, dport=80, flags=flags)
        pkt.time = t + i * 0.001
        cap._on_packet(pkt)
    (src, feats) = (lambda f: (f.src, f.features()))(cap.meter.expire(t + 100)[0])
    assert src == "203.0.113.50"
    assert feats["Total Fwd Packets"] == 20 and feats["Total Backward Packets"] == 0
    assert feats["SYN Flag Count"] == 15 and feats["ACK Flag Count"] == 5
    from ai.data_v2 import FEATURES
    assert set(FEATURES) == set(feats), set(FEATURES) ^ set(feats)
    print("capture ok")
