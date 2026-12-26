#!/usr/bin/env python3
"""Run every fault many times with random severity and score nxray.

  sudo python3 evaluate.py tune 10    runs used to choose the thresholds
  sudo python3 evaluate.py test 30    separate runs, used for the published numbers

Results are saved after every run, so it can be stopped and started again."""
import csv, os, random, statistics, sys, time
from faults import *

SECS = 6
NAMES = list(FAULTS)
FIELDS = ["fault", "run", "settings", "diagnosis", "rtt_avg_ms", "rtt_min_ms", "rtt_max_ms", "retrans", "needless",
          "lost", "lost_pct", "fw_drops", "other_drops", "zwin_pct", "app_avg_ms", "samples", "full", "syns"]


def scenario(fault, rnd):
    """Random but repeatable settings: (server, server_n, client, client_n, link, firewall)"""
    link = f"rate {rnd.randint(20, 100)}mbit delay {rnd.randint(2, 40)}ms limit 5000"
    pick = lambda a, b: round(rnd.uniform(a, b), 2)
    return {
        "healthy":     lambda: ("normal", None, "normal", None, link, False),
        "packet loss": lambda: ("normal", None, "normal", None, f"{link} loss {pick(1, 10)}%", False),
        "bufferbloat": lambda: ("normal", None, "bulk", None,
                                f"rate {rnd.randint(5, 20)}mbit delay {rnd.randint(2, 40)}ms limit 5000", False),
        "firewall":    lambda: ("normal", None, "normal", None, link, rnd.randint(5, 30)),
        "slow app":    lambda: ("slow", pick(0.15, 0.8), "normal", None, link, False),
        "slow reader": lambda: ("normal", None, "slowread", rnd.choice([None, pick(0.3, 2)]), link, False),
        "accept full": lambda: ("noaccept", rnd.randint(1, 8), "flood", rnd.randint(5, 20), link, False),
    }[fault]()


def one_run(which, fault, i):
    server, server_n, client, client_n, link, firewall = scenario(fault, random.Random(f"{which}/{fault}/{i}"))
    app = start_fault(server, link, firewall, server_n)
    try:
        cause, nums = parse(watch(client, SECS, client_n=client_n)[0])
    finally:
        app.kill()
        app.wait()
    settings = f"{link}; server {server} {server_n or ''}; client {client} {client_n or ''}; firewall {firewall}"
    return {"fault": fault, "run": i, "settings": settings, "diagnosis": cause,
            **{k: v for k, v in nums.items() if k in FIELDS}}


def report(rows, which):
    said = NAMES + ["unknown", "nothing seen"]
    said = [s for s in said if s in NAMES or any(r["diagnosis"] == s for r in rows)]
    print(f"\nCONFUSION MATRIX ({which} set, {len(rows)} runs). Rows: real fault. Columns: what nxray said.")
    print(" " * 12 + "".join(s.split()[-1][:8].rjust(9) for s in said))
    for f in NAMES:
        mine = [r["diagnosis"] for r in rows if r["fault"] == f]
        print(f.ljust(12) + "".join((str(mine.count(s)) if s in mine else ".").rjust(9) for s in said))
    faulty = [r for r in rows if r["fault"] != "healthy"]
    healthy = [r for r in rows if r["fault"] == "healthy"]
    right = lambda rs: sum(r["fault"] == r["diagnosis"] for r in rs)
    pct = lambda a, b: f"{a} of {b} ({100 * a / b:.1f}%)" if b else "-"
    print(f"\nFaults named correctly:   {pct(right(faulty), len(faulty))}")
    print(f"False alarms when healthy: {pct(len(healthy) - right(healthy), len(healthy))}")

    print("\nRANGES (lowest / middle / highest)")
    keys = ["lost", "lost_pct", "needless", "rtt_avg_ms", "rtt_min_ms", "zwin_pct", "app_avg_ms"]
    print(" " * 12 + "".join(k.rjust(17) for k in keys))
    for f in NAMES[:-1]:
        line = f.ljust(12)
        for k in keys:
            v = [float(r[k]) for r in rows if r["fault"] == f and r.get(k) not in (None, "")]
            line += ("/".join(f"{x:.3g}" for x in (min(v), statistics.median(v), max(v))) if v else "-").rjust(17)
        print(line)
    wrong = [r for r in rows if r["fault"] != r["diagnosis"]]
    if wrong:
        print("\nMISTAKES")
    for r in wrong:
        print(f"  {r['fault']} #{r['run']} called {r['diagnosis']}: " + " ".join(
            f"{k}={r[k]}" for k in FIELDS[4:] if r.get(k) not in (None, "")) + f"\n     [{r['settings']}]")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("tune", "test"):
        sys.exit(__doc__)
    if os.geteuid():
        sys.exit("run with sudo")
    which, times = sys.argv[1], int(sys.argv[2])
    path = os.path.join(HERE, f"results-{which}.csv")
    rows = list(csv.DictReader(open(path))) if os.path.exists(path) else []
    done = {(r["fault"], int(r["run"])) for r in rows}
    todo = [(f, i) for i in range(times) for f in NAMES if (f, i) not in done]
    began = time.time()
    try:
        with open(path, "a", newline="") as out:
            w = csv.DictWriter(out, FIELDS)
            if not rows:
                w.writeheader()
            for n, (f, i) in enumerate(todo):
                left = f", about {(time.time() - began) / n * (len(todo) - n) / 60:.0f} min left" if n else ""
                print(f"\rrun {n + 1} of {len(todo)}: {f}{left}".ljust(60), end="", flush=True)
                row = one_run(which, f, i)
                w.writerow(row)
                out.flush()
                rows.append(row)
    except KeyboardInterrupt:
        print("\nStopped. Run the same command again to continue.")
    finally:
        sh("./lab.sh down")
        if "SUDO_UID" in os.environ:
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    if rows:
        report(rows, which)


main()
