#!/usr/bin/env python3
"""Quick check: nxray against Linux's own `ss`, then against every fault.
Run:  sudo python3 check.py"""
import os, re, subprocess, sys, time
from faults import *

SECS = 6


def ask_ss(traffic):
    """Average and lowest round trip time according to ss, sampled during the run."""
    rtts, lowest = [], 0
    while traffic.poll() is None:
        out = subprocess.run(inside("server", "ss", "-tinH", "state", "established", "sport = 8080"),
                             capture_output=True, text=True).stdout
        m = re.search(r"\brtt:([\d.]+)/.*?minrtt:([\d.]+)", out, re.S)
        if m:
            rtts.append(float(m.group(1)))
            lowest = float(m.group(2))
        time.sleep(0.1)
    return (sum(rtts) / len(rtts), lowest) if rtts else None


def main():
    if os.geteuid():
        sys.exit("run with sudo")
    good = 0
    try:
        for name, (server, client, link, firewall) in FAULTS.items():
            app = start_fault(server, link, firewall)
            text, ss = watch(client, SECS, ask_ss if name == "healthy" else None)
            app.kill()
            app.wait()
            cause, n = parse(text)
            if name == "healthy":
                print("Round trip time, Linux's own ss against nxray")
                print(f"  ss     average {ss[0]:.1f} ms, lowest {ss[1]:.1f} ms" if ss else "  ss gave no answer")
                print(f"  nxray  average {n.get('rtt_avg_ms', 0):.1f} ms, lowest {n.get('rtt_min_ms', 0):.1f} ms\n")
                print("Does nxray name each fault?")
                print(f"  {'real fault':<13}{'nxray says':<14}{'':<7}resent  fw_drops  rtt_avg  app_ms  no_room%")
            ok = cause == name
            good += ok
            col = lambda k, w, d=0: (f"{n[k]:.{d}f}" if k in n else "-").rjust(w)
            print(f"  {name:<13}{cause:<14}{'ok' if ok else 'WRONG':<7}" + col("retrans", 6) + col("fw_drops", 10)
                  + col("rtt_avg_ms", 9) + col("app_avg_ms", 8) + col("zwin_pct", 10), flush=True)
        print(f"\n{good} of {len(FAULTS)} named correctly")
        print("\nThe full report for the slow app looks like this:")
        server, client, link, firewall = FAULTS["slow app"]
        app = start_fault(server, link, firewall)
        print(watch(client, SECS, script=False)[0])
        app.kill()
        app.wait()
    finally:
        sh("./lab.sh down")
    print("CHECK DONE")


main()
