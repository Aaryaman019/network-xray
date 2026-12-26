#!/usr/bin/env python3
"""How much does nxray slow the machine down?

  sudo python3 overhead.py [ROUNDS]     default 15

Three modes, in a rotating order so slow drift hits all of them equally:
  off      nxray is not running
  totals   nxray as normally used: running totals kept in the kernel
  events   nxray -E: every event is also sent to user space

Client and server share CPU core 0. That core is then always busy, so any extra work
nxray causes shows up directly as lost speed. It also avoids cores going to sleep and
waking up, which is slow and very uneven inside a virtual machine."""
import csv, json, os, re, statistics, subprocess, sys, time
from faults import *

SECS = 3
MODES = ["off", "totals", "events"]
TESTS = {"large transfer": ("bulk", 8 / 1e9, "Gbit/s", 2),
         "tiny messages (worst case)": ("small", 1, "round trips/s", 0)}
PROBES = ["on_state", "on_retransmit", "on_drop", "on_receive", "on_app_recv", "on_app_send", "on_connect_request"]
BPFTOOL = os.environ.get("BPFTOOL", "bpftool")


def traffic(kind):
    out = subprocess.run(inside("client", "taskset", "-c", "0", "./bench", kind, str(SECS)),
                         capture_output=True, text=True, cwd=HERE, timeout=SECS + 30)
    if out.returncode or not float(out.stdout or 0):
        raise RuntimeError(f"traffic failed: {out.stderr.strip()}")
    return float(out.stdout)


def probe_stats():
    """{program name: (times run, nanoseconds spent)} as counted by the kernel."""
    progs = json.loads(subprocess.run([BPFTOOL, "-j", "prog", "show"], capture_output=True, text=True).stdout)
    short = {p[:15]: p for p in PROBES}         # the kernel keeps 15 letters of each name
    return {short[p["name"][:15]]: (p.get("run_cnt", 0), p.get("run_time_ns", 0))
            for p in progs if p.get("name", "")[:15] in short}


def measure(kind, mode, tries=3, stats=False):
    """Returns (speed, events lost, probe statistics)."""
    tool = None
    try:
        if mode != "off":
            tool = subprocess.Popen(["taskset", "-c", "1", "./nxray", "-m", "-N", SERVER_NS,
                                     *(["-E"] if mode == "events" else [])], cwd=HERE, text=True,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            first = tool.stderr.readline()
            if "Watching" not in first:
                sys.exit("nxray failed:\n" + first + tool.stderr.read())
        time.sleep(0.5)
        speed = traffic(kind)
        used = probe_stats() if stats else None
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        if tool:
            tool.kill()
            tool.communicate()
        if tries == 1:
            sys.exit(f"\ngave up after 3 tries: {e}")
        print(f"\n{e}; trying again")
        time.sleep(2)
        return measure(kind, mode, tries - 1, stats)
    lost = 0
    if tool:
        tool.terminate()
        m = re.search(r"lost (\d+)", tool.communicate(timeout=30)[1])
        lost = int(m.group(1)) if m else 0
    return speed, lost, used


def middle_half(v):
    q = statistics.quantiles(v, n=4, method="inclusive")
    return q[0], q[2]


def report(rows, probes, rounds):
    print(f"\r{'':70}\nOVERHEAD: {rounds} rounds of {SECS} seconds. 'Change' compares each round with the same round's off.")
    noisy = False
    for test, (_, scale, unit, digits) in TESTS.items():
        get = lambda mode: [x["speed"] for x in rows if x["test"] == test and x["mode"] == mode]
        base = get("off")
        lo, hi = middle_half(base)
        spread = 100 * (hi - lo) / statistics.median(base)
        noisy |= spread > 15
        print(f"\n{test}   (without nxray, the middle half of rounds differ by {spread:.0f}%)")
        print(f"  {'mode':<8}{unit:>15}{'change':>10}   middle half of rounds")
        for mode in MODES:
            v = get(mode)
            line = f"  {mode:<8}{statistics.median(v) * scale:>15.{digits}f}"
            if mode != "off":
                d = [100 * (a / b - 1) for a, b in zip(v, base)]
                line += f"{statistics.median(d):>+9.1f}%   {middle_half(d)[0]:+.1f}% to {middle_half(d)[1]:+.1f}%"
            print(line)
    print("\nTIME INSIDE NXRAY'S PROBES (counted by the kernel, tiny messages, totals mode)")
    work, used = probes
    total = 0
    for name, (runs, ns) in sorted(used.items(), key=lambda x: -x[1][1]):
        if runs:
            print(f"  {name:<20}{runs:>10} runs {ns / runs:>8.0f} ns each")
            total += ns
    print(f"  together {total / work / 1000:.2f} microseconds per round trip, of {1e6 * SECS / work:.1f} in total")
    print(f"\nevents lost because user space could not keep up: {sum(int(x['events_lost']) for x in rows)}")
    if noisy:
        print("WARNING: too noisy. Speed varied by more than 15% even without nxray, so do not publish the speeds.")
    print("DONE")


def main():
    if os.geteuid():
        sys.exit("run with sudo")
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 15
    sh("make -s nxray bench")
    sh("./lab.sh up")
    server = subprocess.Popen(inside("server", "taskset", "-c", "0", "./bench", "server"), cwd=HERE)
    time.sleep(1)
    rows = []
    try:
        for kind, *_ in TESTS.values():
            traffic(kind)                       # warm up, not counted
        for r in range(rounds):
            for test, (kind, *_) in TESTS.items():
                for k in range(3):
                    mode = MODES[(r + k) % 3]
                    print(f"\rround {r + 1} of {rounds}: {test}, {mode}".ljust(70), end="", flush=True)
                    speed, lost, _ = measure(kind, mode)
                    rows.append({"round": r, "test": test, "mode": mode, "speed": speed, "events_lost": lost})
        # Separate run with the kernel's own stopwatch on, because that stopwatch costs time too
        sh("sysctl -qw kernel.bpf_stats_enabled=1")
        speed, _, used = measure("small", "totals", stats=True)
    finally:
        sh("sysctl -qw kernel.bpf_stats_enabled=0")
        server.kill()
        server.wait()
        sh("./lab.sh down")
    path = os.path.join(HERE, "results-overhead.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, rows[0])
        w.writeheader()
        w.writerows(rows)
    if "SUDO_UID" in os.environ:
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    report(rows, (speed * SECS, used), rounds)


main()
