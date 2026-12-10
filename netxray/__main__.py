"""Entry point: sudo python3 -m netxray [--port N] [--plain]"""
from __future__ import annotations

import argparse
import sys
import time

from .conntrack import ConnTable
from .pollers import QdiscPoller, RouteCache, local_ipv4_addrs
from .rules import Diagnoser

HOLD_S = 10.0   # keep showing a verdict this long after its evidence leaves the window


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="netxray", description="eBPF TCP diagnosis tool")
    ap.add_argument("--port", type=int, default=0, help="only watch this TCP port")
    ap.add_argument("--plain", action="store_true", help="print verdict changes as log lines instead of the TUI")
    ap.add_argument("--all-netns", action="store_true", help="also report other network namespaces")
    ap.add_argument("--debug-events", action="store_true", help="print every decoded event (very noisy)")
    args = ap.parse_args(argv)

    from .collector import Collector
    try:
        coll = Collector(port=args.port, all_netns=args.all_netns)
    except Exception as e:  # BCC compile/attach errors
        print(f"failed to load BPF program: {e}", file=sys.stderr)
        print("run scripts/preflight.sh to check the kernel and headers", file=sys.stderr)
        return 1

    local = local_ipv4_addrs()
    table = ConnTable(local)
    routes = RouteCache()
    qpoll = QdiscPoller()
    diag = Diagnoser(routes.dev_for)
    sticky: dict = {}
    results: dict = {}
    stats = {"eps": 0, "filter": f"port {args.port}" if args.port else "all ports"}
    n_events, last_tick, last_draw, last_addr = 0, time.monotonic(), 0.0, time.monotonic()

    live = None
    if not args.plain:
        from rich.live import Live
        from .ui import render
        live = Live(auto_refresh=False, screen=True)
        live.start()
    else:
        print(f"netxray: watching {stats['filter']}, local addrs {sorted(local)}", flush=True)

    try:
        while True:
            for ev in coll.poll(100):
                if args.debug_events:
                    print(ev, flush=True)
                table.ingest(ev)
                n_events += 1
            now = time.monotonic()

            if now - last_tick >= 1.0:
                stats["eps"] = n_events / (now - last_tick)
                n_events, last_tick = 0, now
                diag.add_qdisc_drops(now, qpoll.poll())
                diag.qdisc_kinds = qpoll.kinds
                results = diag.run(table, now)
                for key, (f, verdicts) in results.items():
                    if verdicts:
                        prev = sticky.get(key)
                        if args.plain and (not prev or prev[0].rule != verdicts[0].rule):
                            c = table.conns[key]
                            print(f"[{time.strftime('%H:%M:%S')}] {c.name}  {verdicts[0].title}", flush=True)
                            for e in verdicts[0].evidence:
                                print(f"      - {e}", flush=True)
                        sticky[key] = (verdicts[0], now)
                for key in [k for k, (v, ts) in sticky.items() if now - ts > HOLD_S or k not in table.conns]:
                    del sticky[key]
                table.expire(now)
                if now - last_addr > 10:   # pick up interfaces created after start
                    table.local_addrs = local_ipv4_addrs()
                    last_addr = now

            if live and now - last_draw >= 0.5:
                live.update(render(table, results, sticky, now, stats), refresh=True)
                last_draw = now
    except KeyboardInterrupt:
        pass
    finally:
        if live:
            live.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
