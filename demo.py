#!/usr/bin/env python3
"""The 60-second demo: two requests feel equally slow, for two different reasons.
Run:  sudo python3 demo.py"""
import csv, os, subprocess, sys
from faults import *

SECS = 8
LINK = "rate 50mbit delay 5ms limit 1000"
SCENES = [
    ("1. A healthy connection", "normal", None, LINK),
    ("2. The website feels slow...", "normal", None, f"{LINK} loss 18%"),
    ("3. The website feels slow again...", "slow", 0.12, LINK),
]
BOLD, DIM, END = ("\033[1m", "\033[2m", "\033[0m") if sys.stdout.isatty() else ("", "", "")


def scene(title, server, server_n, link):
    print(f"\n{BOLD}{'=' * 70}\n{title}{END}", flush=True)
    app = start_fault(server, link, False, server_n)
    tool = subprocess.Popen(["./nxray", "-p", "8080", "-N", SERVER_NS], cwd=HERE, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    first = tool.stderr.readline()
    if "Watching" not in first:
        sys.exit("nxray failed:\n" + first + tool.stderr.read())
    wait = subprocess.run(inside("client", "python3", "workload.py", "client", "timed", str(SECS)),
                          cwd=HERE, capture_output=True, text=True).stdout.strip()
    print(f"What the user notices: each request takes {BOLD}{wait or '?'} ms{END}\n{DIM}What nxray says:{END}", end="")
    tool.terminate()
    print(tool.communicate(timeout=60)[0].rstrip(), flush=True)
    app.kill()
    app.wait()


def main():
    if os.geteuid():
        sys.exit("run with sudo")
    try:
        for s in SCENES:
            scene(*s)
    finally:
        sh("./lab.sh down")
    path = os.path.join(HERE, "results-test.csv")
    if os.path.exists(path):
        rows = list(csv.DictReader(open(path)))
        bad = [r for r in rows if r["fault"] != "healthy"]
        good = [r for r in rows if r["fault"] == "healthy"]
        print(f"\n{BOLD}{'=' * 70}\n4. How often is it right?{END}")
        print(f"Faults named correctly: {sum(r['fault'] == r['diagnosis'] for r in bad)} of {len(bad)}")
        print(f"False alarms on healthy connections: {sum(r['diagnosis'] != 'healthy' for r in good)} of {len(good)}")


main()
