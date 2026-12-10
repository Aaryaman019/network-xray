"""Diagnosis engine: turns per-connection features into a verdict with evidence.

Each rule looks at the last WINDOW_S seconds of one connection. Rules are
listed in priority order: a concrete local drop (with a kernel drop reason)
beats an inference from TCP behaviour, because it is direct evidence.
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from .conntrack import ConnState, ConnTable
from .events import TCP_FLAG_SYN

WINDOW_S = 5.0
MSS_GUESS = 1448

# Thresholds. Starting points; tune them for your machine.
PATH_LOSS_MIN_RETX = 5            # retransmits in the window
BLOAT_RATIO = 2.0                  # srtt > 2 x min_rtt ...
BLOAT_MIN_EXCESS_US = 5000         # ... and at least 5 ms above it (ignores LAN jitter)
BLOAT_MIN_SAMPLES = 5
ZERO_WND_MIN_FRACTION = 0.05       # a rare zero window on a 2 Gbit/s flow is normal


@dataclass
class Features:
    retx: int = 0
    drops: Counter = field(default_factory=Counter)
    drop_locs: Counter = field(default_factory=Counter)
    syn_no_socket: int = 0
    samples: int = 0
    srtt_us: int = 0
    min_rtt_us: int = 0
    cwnd: int = 0
    zero_wnd: int = 0
    min_snd_wnd: int | None = None
    bytes_acked: int = 0
    refused: bool = False
    route_dev: str = "?"
    qdisc_drops: int = 0

    @property
    def segments(self) -> int:
        return self.bytes_acked // MSS_GUESS + self.retx

    @property
    def retx_rate(self) -> float:
        return self.retx / self.segments if self.segments else 0.0


@dataclass
class Verdict:
    rule: str
    title: str
    evidence: list[str]
    severity: str = "bad"     # "bad" | "warn"


def features(c: ConnState, now: float, qdisc_drops_by_dev: dict[str, int], route_dev: str) -> Features:
    f = Features(route_dev=route_dev, min_rtt_us=c.min_rtt_us)
    lo = now - WINDOW_S
    f.retx = sum(1 for t in c.retx_ts if t >= lo)
    for ts, reason, loc, flags in c.drops:
        if ts >= lo:
            f.drops[reason] += 1
            f.drop_locs[(reason, loc)] += 1
            if reason == "NO_SOCKET" and flags & TCP_FLAG_SYN:
                f.syn_no_socket += 1
    prev_una = None
    for s in c.samples:
        if s.ts < lo:
            prev_una = s.snd_una
            continue
        f.samples += 1
        if s.snd_wnd == 0:
            f.zero_wnd += 1
        f.min_snd_wnd = s.snd_wnd if f.min_snd_wnd is None else min(f.min_snd_wnd, s.snd_wnd)
        if prev_una is not None:
            d = (s.snd_una - prev_una) & 0xFFFFFFFF   # sequence numbers wrap at 2^32
            if d < 1 << 30:
                f.bytes_acked += d
        prev_una = s.snd_una
    if f.samples:
        f.srtt_us = c.samples[-1].srtt_us
        f.cwnd = c.samples[-1].cwnd
    # Refused = a RST arrived and the socket went SYN_SENT -> CLOSE right after.
    # (A SYN_SENT -> CLOSE without a RST is a connect timeout, not a refusal.)
    f.refused = c.refused_ts is not None and c.refused_ts >= lo and any(
        abs(c.refused_ts - t) < 1.0 for t in c.rst_rx)
    f.qdisc_drops = qdisc_drops_by_dev.get(route_dev, 0)
    return f


def local_loss(f: Features) -> int:
    """Drops on this host that mean a packet was actually lost.

    TCP_* reasons (TCP_OLD_DATA, TCP_OLD_SEQUENCE, ...) are TCP discarding
    duplicates it already has, which is a *symptom* of retransmission, not a
    cause. NOT_SPECIFIED is too vague to blame.
    """
    return sum(n for r, n in f.drops.items() if not r.startswith("TCP_") and r != "NOT_SPECIFIED")


def _loc(f: Features, reason: str) -> str:
    locs = [loc for (r, loc), _ in f.drop_locs.most_common() if r == reason]
    return locs[0] if locs else "?"


def rule_no_listener(c: ConnState, f: Features) -> Verdict | None:
    l, lp, r, rp = c.key
    if f.syn_no_socket:
        return Verdict("no_listener", f"Nothing listening on local port {lp}", [
            f"{f.syn_no_socket} SYN(s) from {r} dropped with reason NO_SOCKET in {_loc(f, 'NO_SOCKET')}",
            "the kernel found no socket for this port and answered with RST",
            f"check: ss -ltn 'sport = :{lp}'",
        ])
    if f.refused:
        return Verdict("no_listener", f"Connection refused: nothing listening on {r}:{rp}", [
            "RST received while in SYN_SENT, then SYN_SENT -> CLOSE",
            "the remote host is up (it answered) but no process listens on that port",
        ])
    return None


def rule_netfilter(c: ConnState, f: Features) -> Verdict | None:
    n = f.drops.get("NETFILTER_DROP", 0)
    if not n:
        return None
    l, lp, r, rp = c.key
    return Verdict("netfilter_drop", "Dropped by the local firewall (netfilter)", [
        f"{n} packet(s) dropped with reason NETFILTER_DROP in {_loc(f, 'NETFILTER_DROP')}",
        "a nftables/iptables rule returned DROP for this flow",
        f"check: nft list ruleset | grep -n {lp}   (or iptables -L -v -n)",
    ])


def rule_qdisc_loss(c: ConnState, f: Features, qdisc_kind: str = "?") -> Verdict | None:
    local = f.qdisc_drops + f.drops.get("QDISC_DROP", 0)
    if not (f.retx and local):
        return None
    return Verdict("qdisc_loss", f"Packet loss in the local qdisc on {f.route_dev}", [
        f"tc: {qdisc_kind} qdisc on {f.route_dev} dropped {f.qdisc_drops} packet(s) in the last {WINDOW_S:.0f}s",
        f"{f.retx} retransmit(s) on this connection in the same window",
        f"check: tc -s qdisc show dev {f.route_dev}",
    ])


def rule_receiver_limited(c: ConnState, f: Features) -> Verdict | None:
    rcvbuf = f.drops.get("SOCKET_RCVBUFF", 0)
    zw = f.zero_wnd and f.zero_wnd / max(f.samples, 1) >= ZERO_WND_MIN_FRACTION
    if not (zw or rcvbuf):
        return None
    ev = []
    if zw:
        ev.append(f"peer advertised a zero receive window in {f.zero_wnd}/{f.samples} samples")
        ev.append("its socket buffer is full: the receiving app is not calling recv() fast enough")
    if rcvbuf:
        ev.append(f"{rcvbuf} packet(s) dropped locally with SOCKET_RCVBUFF")
    return Verdict("receiver_limited", "Receiver-limited: the app on the other end reads too slowly", ev, "warn")


def rule_path_loss(c: ConnState, f: Features) -> Verdict | None:
    if f.retx < PATH_LOSS_MIN_RETX:
        return None
    if f.qdisc_drops or local_loss(f):
        return None   # we have a local explanation; another rule owns it
    return Verdict("path_loss", "Packet loss on the network path (not on this host)", [
        f"{f.retx} retransmits in {WINDOW_S:.0f}s (~{f.retx_rate:.2%} of ~{f.segments} segments)",
        "no local loss: no kfree_skb loss reasons and qdisc drop counters did not move",
        f"cwnd now {f.cwnd} segments",
    ])


def rule_bufferbloat(c: ConnState, f: Features) -> Verdict | None:
    if f.samples < BLOAT_MIN_SAMPLES or not f.min_rtt_us or f.retx:
        return None
    if f.srtt_us > BLOAT_RATIO * f.min_rtt_us and f.srtt_us - f.min_rtt_us >= BLOAT_MIN_EXCESS_US:
        return Verdict("bufferbloat", "Queueing delay (bufferbloat) on the path", [
            f"srtt {f.srtt_us / 1000:.1f} ms vs min_rtt {f.min_rtt_us / 1000:.2f} ms "
            f"({f.srtt_us / f.min_rtt_us:.1f}x) with no loss",
            "packets wait in an oversized queue at the bottleneck instead of being dropped",
            f"cwnd {f.cwnd} segments keeps that queue full",
        ], "warn")
    return None


class Diagnoser:
    def __init__(self, route_dev_for=lambda ip: "?"):
        self.route_dev_for = route_dev_for
        self.qdisc_hist: deque = deque()   # (ts, dev, n)
        self.qdisc_kinds: dict[str, str] = {}

    def add_qdisc_drops(self, now: float, delta: dict[str, int]) -> None:
        for dev, n in delta.items():
            self.qdisc_hist.append((now, dev, n))
        while self.qdisc_hist and now - self.qdisc_hist[0][0] > WINDOW_S:
            self.qdisc_hist.popleft()

    def qdisc_drops_window(self, now: float) -> dict[str, int]:
        out: dict[str, int] = {}
        for ts, dev, n in self.qdisc_hist:
            if now - ts <= WINDOW_S:
                out[dev] = out.get(dev, 0) + n
        return out

    def diagnose(self, c: ConnState, now: float, qd: dict[str, int] | None = None) -> tuple[Features, list[Verdict]]:
        qd = self.qdisc_drops_window(now) if qd is None else qd
        dev = self.route_dev_for(c.key[2])
        f = features(c, now, qd, dev)
        out = []
        for rule in (rule_no_listener, rule_netfilter,
                     lambda c, f: rule_qdisc_loss(c, f, self.qdisc_kinds.get(dev, "?")),
                     rule_receiver_limited, rule_path_loss, rule_bufferbloat):
            v = rule(c, f)
            if v:
                out.append(v)
        return f, out

    def run(self, table: ConnTable, now: float) -> dict:
        qd = self.qdisc_drops_window(now)
        return {k: self.diagnose(c, now, qd) for k, c in table.conns.items()}
