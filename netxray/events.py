"""Event definitions shared by the collector, the connection table and the tests.

The ctypes struct must match `struct event` in bpf/netxray.bpf.c field for field.
"""
from __future__ import annotations

import ctypes
import re
import socket
import struct
from dataclasses import dataclass

EV_PROBE, EV_RETX, EV_STATE, EV_RST_TX, EV_RST_RX, EV_DROP = 1, 2, 3, 4, 5, 6

# include/net/tcp_states.h
TCP_STATES = {
    1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1",
    5: "FIN_WAIT2", 6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT",
    9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}
TCP_ESTABLISHED, TCP_SYN_SENT, TCP_SYN_RECV, TCP_CLOSE = 1, 2, 3, 7

TCP_FLAG_SYN, TCP_FLAG_RST, TCP_FLAG_ACK = 0x02, 0x04, 0x10


class RawEvent(ctypes.Structure):
    _fields_ = [
        ("ts_ns", ctypes.c_uint64),
        ("location", ctypes.c_uint64),
        ("type", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("saddr", ctypes.c_uint32),
        ("daddr", ctypes.c_uint32),
        ("sport", ctypes.c_uint16),
        ("dport", ctypes.c_uint16),
        ("srtt_us", ctypes.c_uint32),
        ("snd_cwnd", ctypes.c_uint32),
        ("ssthresh", ctypes.c_uint32),
        ("snd_wnd", ctypes.c_uint32),
        ("rcv_wnd", ctypes.c_uint32),
        ("snd_una", ctypes.c_uint32),
        ("reason", ctypes.c_uint32),
        ("oldstate", ctypes.c_uint16),
        ("newstate", ctypes.c_uint16),
        ("tcpflags", ctypes.c_uint8),
        ("pad", ctypes.c_uint8 * 3),
        ("comm", ctypes.c_char * 16),
    ]


def ip_str(raw: int) -> str:
    # The kernel stored the address bytes in network order; on a little-endian
    # host the u32 we read back has them reversed, so pack as little-endian
    # to recover the original byte sequence.
    return socket.inet_ntoa(struct.pack("<I", raw))


@dataclass
class Event:
    """Decoded event. Times are in seconds (float) on the CLOCK_MONOTONIC scale."""
    type: int
    ts: float
    saddr: str
    sport: int
    daddr: str
    dport: int
    pid: int = 0
    comm: str = ""
    srtt_us: int = 0
    snd_cwnd: int = 0
    ssthresh: int = 0
    snd_wnd: int = 0
    rcv_wnd: int = 0
    snd_una: int = 0
    reason: str = ""
    location: str = ""
    oldstate: int = 0
    newstate: int = 0
    tcpflags: int = 0

    @classmethod
    def from_raw(cls, r: RawEvent, reasons: dict[int, str], ksym) -> "Event":
        return cls(
            type=r.type,
            ts=r.ts_ns / 1e9,
            saddr=ip_str(r.saddr), sport=r.sport,
            daddr=ip_str(r.daddr), dport=r.dport,
            pid=r.pid, comm=r.comm.decode(errors="replace"),
            srtt_us=r.srtt_us, snd_cwnd=r.snd_cwnd, ssthresh=r.ssthresh,
            snd_wnd=r.snd_wnd, rcv_wnd=r.rcv_wnd, snd_una=r.snd_una,
            reason=reasons.get(r.reason, str(r.reason)) if r.type == EV_DROP else "",
            location=ksym(r.location) if r.type == EV_DROP else "",
            oldstate=r.oldstate, newstate=r.newstate, tcpflags=r.tcpflags,
        )


_FORMAT_PATHS = (
    "/sys/kernel/tracing/events/skb/kfree_skb/format",
    "/sys/kernel/debug/tracing/events/skb/kfree_skb/format",
)


def load_drop_reasons(text: str | None = None) -> dict[int, str]:
    """Map drop-reason numbers to names.

    enum skb_drop_reason is renumbered between kernel versions, so it is never
    hardcoded. The tracepoint's print format contains the live mapping:
        __print_symbolic(REC->reason, { 2, "NOT_SPECIFIED" }, { 3, "NO_SOCKET" }, ...)
    """
    if text is None:
        for p in _FORMAT_PATHS:
            try:
                with open(p) as f:
                    text = f.read()
                break
            except OSError:
                continue
        else:
            return {}
    return {int(n): name for n, name in re.findall(r'\{\s*(\d+)\s*,\s*"([A-Z0-9_]+)"\s*\}', text)}
