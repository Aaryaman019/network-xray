#!/usr/bin/env python3
"""First experiment, before the C program: create each fault once and show which kernel signal moves.
Run:  sudo python3 experiments/step3.py"""
import os, re, signal, subprocess, sys, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # the project folder
SECS = 6
SHAPE = "rate 50mbit delay 5ms"          # a normal, healthy link

# name: (server mode, client mode, router link, firewall on server)
FAULTS = {
    "healthy":      ("normal",   "normal",   f"{SHAPE} limit 1000", False),
    "packet loss":  ("normal",   "normal",   f"{SHAPE} limit 1000 loss 5%", False),
    "bufferbloat":  ("normal",   "bulk",     "rate 10mbit delay 5ms limit 5000", False),
    "firewall":     ("normal",   "normal",   f"{SHAPE} limit 1000", True),
    "slow app":     ("slow",     "normal",   f"{SHAPE} limit 1000", False),
    "slow reader":  ("normal",   "slowread", f"{SHAPE} limit 1000", False),
    "accept full":  ("noaccept", "flood",    f"{SHAPE} limit 1000", False),
}
# heading: (signal name in signals.bt, divide by)
COLS = {"resent": ("retransmits", 1), "fw_drops": ("fw_drops", 1), "rtt_min_ms": ("rtt_min_us", 1000),
        "rtt_max_ms": ("rtt_max_us", 1000), "app_ms": ("app_delay_max_us", 1000),
        "zero_win": ("zero_window", 1), "queue_full": ("accept_full", 1)}


def cell(r, sig, div):
    return ("-" if sig not in r else str(round(r[sig] / div))).rjust(12)


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True, cwd=HERE, stdout=subprocess.DEVNULL)


def netfilter_code():
    fmt = open("/sys/kernel/tracing/events/skb/kfree_skb/format").read()
    return re.search(r'(\d+), "NETFILTER_DROP"', fmt).group(1)


def run(server, client, link, firewall):
    sh("./lab.sh up")
    sh(f"ip netns exec nx-router tc qdisc add dev to-client root netem {link}")
    if firewall:
        sh("ip netns exec nx-server nft 'table inet nx { chain in { type filter hook input priority 0;"
           " tcp dport 8080 numgen random mod 100 < 20 drop; }; }'")
    ns = str(os.stat("/run/netns/nx-server").st_ino)
    srv = subprocess.Popen(["ip", "netns", "exec", "nx-server", "python3", "workload.py", "server", server], cwd=HERE)
    bt = subprocess.Popen(["bpftrace", "experiments/signals.bt", ns, netfilter_code()], cwd=HERE,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    head = ""
    for line in bt.stdout:
        head += line
        if "READY" in line:
            break
    else:
        srv.kill()
        sys.exit("bpftrace failed:\n" + head)
    subprocess.run(["ip", "netns", "exec", "nx-client", "python3", "workload.py", "client", client, str(SECS)], cwd=HERE)
    bt.send_signal(signal.SIGINT)
    out, _ = bt.communicate(timeout=60)
    srv.kill()
    srv.wait()
    return {k: int(v) for k, v in re.findall(r"@(\w+): (\d+)", out)}


def main():
    if os.geteuid():
        sys.exit("run with sudo")
    print("fault".ljust(13) + "".join(c.rjust(12) for c in COLS))
    try:
        for name, args in FAULTS.items():
            r = run(*args)
            print(name.ljust(13) + "".join(cell(r, *c) for c in COLS.values()), flush=True)
    finally:
        sh("./lab.sh down")
    print("DONE")


main()
