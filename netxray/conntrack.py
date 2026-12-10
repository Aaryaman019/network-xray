"""Connection table: folds the raw event stream into per-connection state."""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from .events import (EV_DROP, EV_PROBE, EV_RETX, EV_RST_RX, EV_RST_TX, EV_STATE,
                     TCP_CLOSE, TCP_SYN_SENT, Event)

Key = tuple[str, int, str, int]   # (local ip, local port, remote ip, remote port)

HISTORY_S = 30.0       # how much per-connection history to keep
EVICT_CLOSED_S = 60.0  # forget closed connections after this long

SAMPLE_EVERY_S = 0.005

# Drop reasons that are normal TCP housekeeping, not packet loss.
# QUEUE_PURGE: unread data freed when a socket closes.
NOISE_REASONS = {"QUEUE_PURGE"}


@dataclass
class Sample:
    ts: float
    srtt_us: int
    cwnd: int
    snd_wnd: int
    snd_una: int


@dataclass
class ConnState:
    key: Key
    first_seen: float
    last_seen: float
    state: int = 0
    comm: str = ""
    pid: int = 0
    samples: deque = field(default_factory=lambda: deque(maxlen=8192))
    retx_ts: deque = field(default_factory=lambda: deque(maxlen=4096))
    drops: deque = field(default_factory=lambda: deque(maxlen=1024))  # (ts, reason, location, flags)
    drop_totals: Counter = field(default_factory=Counter)
    rst_rx: deque = field(default_factory=lambda: deque(maxlen=64))
    rst_tx: deque = field(default_factory=lambda: deque(maxlen=64))
    refused_ts: float | None = None   # SYN_SENT -> CLOSE seen
    min_rtt_us: int = 0               # lowest srtt sample seen (userspace: tcp_probe has no min_rtt)
    closed_at: float | None = None

    @property
    def name(self) -> str:
        l, lp, r, rp = self.key
        return f"{l}:{lp} -> {r}:{rp}"

    @property
    def last(self) -> Sample | None:
        return self.samples[-1] if self.samples else None


class ConnTable:
    def __init__(self, local_addrs: set[str] | None = None):
        self.conns: dict[Key, ConnState] = {}
        self.local_addrs = local_addrs or {"127.0.0.1"}
        self.drop_log: deque = deque(maxlen=5000)   # (ts, reason, location, key) for the drop panel
        self.ignored = 0
        self._pending_comm: dict[tuple[str, int], tuple[str, int]] = {}

    # Orientation ----------------------------------------------------------
    # TCP tracepoints describe a socket, so saddr is always our side. Dropped
    # packets can be incoming (saddr = remote) or outgoing (saddr = us), so
    # for drops we decide by checking which address belongs to this host.
    def _key_for_drop(self, ev: Event) -> Key:
        rev: Key = (ev.daddr, ev.dport, ev.saddr, ev.sport)
        fwd: Key = (ev.saddr, ev.sport, ev.daddr, ev.dport)
        if rev in self.conns:
            return rev
        if fwd in self.conns:
            return fwd
        if ev.daddr in self.local_addrs and ev.saddr not in self.local_addrs:
            return rev
        return fwd

    def _get(self, key: Key, ts: float) -> ConnState:
        c = self.conns.get(key)
        # A closed row whose 4-tuple shows up again is a new connection.
        if c is None or (c.state == TCP_CLOSE and c.closed_at is not None and ts - c.closed_at > 1.0):
            c = ConnState(key=key, first_seen=ts, last_seen=ts)
            self.conns[key] = c
        c.last_seen = max(c.last_seen, ts)
        return c

    # Ingest ---------------------------------------------------------------
    def ingest(self, ev: Event) -> None:
        if ev.type == EV_DROP:
            if ev.reason in NOISE_REASONS:
                return
            key = self._key_for_drop(ev)
            if key[0] not in self.local_addrs:
                self.ignored += 1
                return
            c = self._get(key, ev.ts)
            c.drops.append((ev.ts, ev.reason, ev.location, ev.tcpflags))
            c.drop_totals[ev.reason] += 1
            self.drop_log.append((ev.ts, ev.reason, ev.location, key))
            return

        # Socket events: saddr is our end. Events for sockets that live in
        # another network namespace (lab peers) carry addresses we do not own.
        if ev.saddr not in self.local_addrs:
            self.ignored += 1
            return
        if ev.sport == 0:
            # CLOSE -> SYN_SENT fires inside connect() before the local port is
            # chosen. Remember who called connect() and attach it to the row
            # once the real port shows up.
            if ev.type == EV_STATE and ev.newstate == TCP_SYN_SENT:
                self._pending_comm[(ev.daddr, ev.dport)] = (ev.comm, ev.pid)
            return
        key: Key = (ev.saddr, ev.sport, ev.daddr, ev.dport)
        c = self._get(key, ev.ts)
        if not c.comm and (ev.daddr, ev.dport) in self._pending_comm:
            c.comm, c.pid = self._pending_comm.pop((ev.daddr, ev.dport))

        if ev.type == EV_PROBE:
            # tcp_probe can fire 100k+/s on a fast flow. Keep one sample per
            # SAMPLE_EVERY_S, plus every zero-window sample (those matter).
            last = c.samples[-1] if c.samples else None
            if last and ev.ts - last.ts < SAMPLE_EVERY_S and ev.snd_wnd != 0:
                if ev.srtt_us and ev.srtt_us < c.min_rtt_us:
                    c.min_rtt_us = ev.srtt_us
                return
            c.samples.append(Sample(ev.ts, ev.srtt_us, ev.snd_cwnd, ev.snd_wnd, ev.snd_una))
            if ev.srtt_us and (c.min_rtt_us == 0 or ev.srtt_us < c.min_rtt_us):
                c.min_rtt_us = ev.srtt_us
        elif ev.type == EV_RETX:
            c.retx_ts.append(ev.ts)
        elif ev.type == EV_STATE:
            if ev.oldstate == TCP_SYN_SENT and ev.newstate == TCP_CLOSE:
                c.refused_ts = ev.ts
            c.state = ev.newstate
            if ev.newstate == TCP_CLOSE:
                c.closed_at = ev.ts
        elif ev.type == EV_RST_RX:
            c.rst_rx.append(ev.ts)
        elif ev.type == EV_RST_TX:
            c.rst_tx.append(ev.ts)

    def expire(self, now: float) -> None:
        for k in [k for k, c in self.conns.items()
                  if (c.closed_at is not None and now - c.closed_at > EVICT_CLOSED_S)
                  or now - c.last_seen > 5 * EVICT_CLOSED_S]:
            del self.conns[k]
        for c in self.conns.values():
            while c.samples and now - c.samples[0].ts > HISTORY_S:
                c.samples.popleft()
            while c.retx_ts and now - c.retx_ts[0] > HISTORY_S:
                c.retx_ts.popleft()
            while c.drops and now - c.drops[0][0] > HISTORY_S:
                c.drops.popleft()
