"""Side-channel data that the BPF probes do not give us: qdisc counters, routes, local IPs."""
from __future__ import annotations

import json
import subprocess


def _run_json(cmd: list[str]):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=2, check=True).stdout
        return json.loads(out) if out.strip() else []
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def parse_qdisc_drops(qdiscs: list[dict]) -> dict[str, int]:
    """Sum the `drops` counter of every root qdisc per device.

    A qdisc (queueing discipline) is the queue between the TCP/IP stack and the
    NIC driver on egress. netem, tbf, fq_codel and pfifo are qdiscs. When a
    qdisc drops a packet it increments its own counter, which `tc -s qdisc`
    shows. On kernels before ~6.10 those drops reach kfree_skb as
    NOT_SPECIFIED rather than QDISC_DROP, so the counters are the reliable signal.
    Child qdiscs are skipped so a drop is not counted twice.
    """
    drops: dict[str, int] = {}
    for q in qdiscs:
        if q.get("root") is not True and q.get("parent") not in (None, "root"):
            continue
        dev = q.get("dev")
        if dev:
            drops[dev] = drops.get(dev, 0) + int(q.get("drops", 0))
    return drops


class QdiscPoller:
    """Turns cumulative tc drop counters into per-poll deltas."""

    def __init__(self, runner=None):
        self._runner = runner or (lambda: _run_json(["tc", "-s", "-j", "qdisc", "show"]))
        self._last: dict[str, int] | None = None
        self.kinds: dict[str, str] = {}

    def poll(self) -> dict[str, int]:
        qd = self._runner()
        for q in qd:
            if q.get("root") is True and q.get("dev"):
                self.kinds[q["dev"]] = q.get("kind", "?")
        cur = parse_qdisc_drops(qd)
        if self._last is None:
            self._last = cur
            return {}
        delta = {d: cur[d] - self._last.get(d, 0) for d in cur if cur[d] > self._last.get(d, 0)}
        self._last = cur
        return delta


class RouteCache:
    """Which local interface does traffic to a given remote IP leave through?"""

    def __init__(self):
        self._cache: dict[str, str] = {}

    def dev_for(self, ip: str) -> str:
        if ip not in self._cache:
            r = _run_json(["ip", "-j", "route", "get", ip])
            self._cache[ip] = r[0].get("dev", "?") if r else "?"
        return self._cache[ip]


def local_ipv4_addrs() -> set[str]:
    addrs = {"127.0.0.1"}
    for link in _run_json(["ip", "-j", "addr", "show"]):
        for a in link.get("addr_info", []):
            if a.get("family") == "inet":
                addrs.add(a["local"])
    return addrs
