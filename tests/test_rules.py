"""Rule tests with synthetic event streams. No kernel or root needed: python3 -m pytest"""
from netxray.conntrack import ConnTable
from netxray.events import (EV_DROP, EV_PROBE, EV_RETX, EV_RST_RX, EV_STATE, TCP_CLOSE,
                            TCP_ESTABLISHED, TCP_FLAG_SYN, TCP_SYN_SENT, Event, load_drop_reasons)
from netxray.pollers import QdiscPoller, parse_qdisc_drops
from netxray.rules import Diagnoser

US, PEER = "10.0.0.1", "10.0.0.2"
LOCAL = {US, "127.0.0.1"}


def ev(t, ts, **kw):
    base = dict(type=t, ts=ts, saddr=US, sport=40000, daddr=PEER, dport=5201)
    base.update(kw)
    return Event(**base)


def established(table, ts=0.0):
    table.ingest(ev(EV_STATE, ts, oldstate=TCP_CLOSE, newstate=TCP_SYN_SENT, sport=0, comm="client"))
    table.ingest(ev(EV_STATE, ts + 0.001, oldstate=TCP_SYN_SENT, newstate=TCP_ESTABLISHED))


def probes(table, t0, t1, srtt=lambda t: 1000, wnd=lambda t: 65535, step=0.01):
    una, t = 0, t0
    while t < t1:
        una += 14480
        table.ingest(ev(EV_PROBE, t, srtt_us=srtt(t), snd_cwnd=10, snd_wnd=wnd(t), snd_una=una & 0xFFFFFFFF))
        t += step


def verdicts(table, now, qdisc=None, dev="eth0"):
    d = Diagnoser(lambda ip: dev)
    if qdisc:
        d.add_qdisc_drops(now, qdisc)
    key = next(k for k in table.conns if k[2] == PEER)
    return [v.rule for v in d.diagnose(table.conns[key], now)[1]]


def test_healthy_connection_has_no_verdict():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6)
    assert verdicts(t, 6) == []


def test_no_listener_server_side():
    t = ConnTable(LOCAL)
    # Incoming SYN from PEER to our port 9998: saddr is the remote side.
    t.ingest(ev(EV_DROP, 1.0, saddr=PEER, sport=5555, daddr=US, dport=9998,
                reason="NO_SOCKET", location="tcp_v4_rcv", tcpflags=TCP_FLAG_SYN))
    key = (US, 9998, PEER, 5555)
    assert key in t.conns
    v = Diagnoser().diagnose(t.conns[key], 2.0)[1]
    assert v[0].rule == "no_listener" and "9998" in v[0].title


def test_connection_refused_client_side():
    t = ConnTable(LOCAL)
    t.ingest(ev(EV_STATE, 1.0, oldstate=TCP_CLOSE, newstate=TCP_SYN_SENT, sport=0, comm="curl"))
    t.ingest(ev(EV_RST_RX, 1.001))
    t.ingest(ev(EV_STATE, 1.002, oldstate=TCP_SYN_SENT, newstate=TCP_CLOSE))
    assert verdicts(t, 2.0)[0] == "no_listener"
    assert t.conns[(US, 40000, PEER, 5201)].comm == "curl"


def test_connect_timeout_is_not_refused():
    t = ConnTable(LOCAL)
    t.ingest(ev(EV_STATE, 1.0, oldstate=TCP_SYN_SENT, newstate=TCP_CLOSE))
    assert "no_listener" not in verdicts(t, 2.0)


def test_netfilter_drop():
    t = ConnTable(LOCAL)
    t.ingest(ev(EV_DROP, 1.0, saddr=PEER, sport=5555, daddr=US, dport=9997,
                reason="NETFILTER_DROP", location="nf_hook_slow", tcpflags=TCP_FLAG_SYN))
    c = t.conns[(US, 9997, PEER, 5555)]
    assert Diagnoser().diagnose(c, 2.0)[1][0].rule == "netfilter_drop"


def test_qdisc_loss_needs_qdisc_drops_and_retransmits():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6)
    for i in range(10):
        t.ingest(ev(EV_RETX, 2 + i * 0.3))
    assert verdicts(t, 6, qdisc={"eth0": 40})[0] == "qdisc_loss"
    # Same retransmits, drops on a different interface: not our qdisc -> path loss.
    assert verdicts(t, 6, qdisc={"eth9": 40})[0] == "path_loss"


def test_path_loss_ignores_tcp_housekeeping_drops():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6)
    for i in range(10):
        t.ingest(ev(EV_RETX, 2 + i * 0.3))
    t.ingest(ev(EV_DROP, 3, saddr=PEER, sport=5201, daddr=US, dport=40000, reason="TCP_OLD_DATA"))
    assert verdicts(t, 6) == ["path_loss"]


def test_bufferbloat():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6, srtt=lambda x: 10_000 if x < 1 else 120_000)
    assert verdicts(t, 6) == ["bufferbloat"]


def test_bufferbloat_suppressed_by_loss():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6, srtt=lambda x: 10_000 if x < 1 else 120_000)
    for i in range(6):
        t.ingest(ev(EV_RETX, 3 + i * 0.1))
    assert "bufferbloat" not in verdicts(t, 6)


def test_small_rtt_jitter_is_not_bufferbloat():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6, srtt=lambda x: 50 if x < 1 else 400)   # 8x, but only 0.35 ms extra
    assert verdicts(t, 6) == []


def test_receiver_limited():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6, wnd=lambda x: 0 if int(x * 10) % 3 == 0 else 4096, step=0.05)
    assert verdicts(t, 6) == ["receiver_limited"]


def test_rare_zero_window_is_ignored():
    t = ConnTable(LOCAL)
    established(t)
    probes(t, 0.1, 6, step=0.006)
    t.ingest(ev(EV_PROBE, 5.5, srtt_us=1000, snd_cwnd=10, snd_wnd=0, snd_una=1))
    assert verdicts(t, 6) == []


def test_other_namespace_sockets_are_ignored():
    t = ConnTable(LOCAL)
    t.ingest(ev(EV_PROBE, 1.0, saddr="10.99.0.5", srtt_us=10))
    assert not t.conns and t.ignored == 1


def test_drop_reason_parsing():
    fmt = 'print fmt: "...", __print_symbolic(REC->reason, { 2, "NOT_SPECIFIED" }, { 3, "NO_SOCKET" }, { 12, "NETFILTER_DROP" })'
    assert load_drop_reasons(fmt) == {2: "NOT_SPECIFIED", 3: "NO_SOCKET", 12: "NETFILTER_DROP"}


def test_qdisc_counter_deltas():
    snaps = iter([
        [{"kind": "netem", "root": True, "dev": "eth0", "drops": 10}],
        [{"kind": "netem", "root": True, "dev": "eth0", "drops": 25},
         {"kind": "pfifo", "parent": "1:1", "dev": "eth0", "drops": 99}],
    ])
    p = QdiscPoller(runner=lambda: next(snaps))
    assert p.poll() == {}
    assert p.poll() == {"eth0": 15}
    assert p.kinds["eth0"] == "netem"
    assert parse_qdisc_drops([{"root": True, "dev": "lo", "drops": 0}]) == {"lo": 0}
