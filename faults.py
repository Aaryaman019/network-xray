"""The faults the lab can create, and how to run traffic through one of them."""
import os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SHAPE = "rate 50mbit delay 5ms"          # a normal, healthy link

# name: (server mode, client mode, router link, firewall on server)
FAULTS = {
    "healthy":     ("normal",   "normal",   f"{SHAPE} limit 1000", False),
    "packet loss": ("normal",   "normal",   f"{SHAPE} limit 1000 loss 5%", False),
    "bufferbloat": ("normal",   "bulk",     "rate 10mbit delay 5ms limit 5000", False),
    "firewall":    ("normal",   "normal",   f"{SHAPE} limit 1000", True),
    "slow app":    ("slow",     "normal",   f"{SHAPE} limit 1000", False),
    "slow reader": ("normal",   "slowread", f"{SHAPE} limit 1000", False),
    "accept full": ("noaccept", "flood",    f"{SHAPE} limit 1000", False),
}
SERVER_NS = "/run/netns/nx-server"


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True, cwd=HERE, stdout=subprocess.DEVNULL)


def inside(machine, *cmd):
    return ["ip", "netns", "exec", f"nx-{machine}", *cmd]


def start_fault(server, link, firewall, server_n=None):
    """Build a fresh lab with one fault in it. Returns the running server app."""
    sh("./lab.sh up")
    sh(f"ip netns exec nx-router tc qdisc add dev to-client root netem {link}")
    if firewall:                         # True, or the percentage to drop
        percent = 20 if firewall is True else firewall
        sh("ip netns exec nx-server nft 'table inet nx { chain in { type filter hook input priority 0;"
           f" tcp dport 8080 numgen random mod 100 < {percent} drop; }}; }}'")
    app = subprocess.Popen(inside("server", "python3", "workload.py", "server", server,
                                  *([str(server_n)] if server_n else [])), cwd=HERE)
    for _ in range(100):                 # wait until it is listening
        if subprocess.run(inside("server", "ss", "-ltnH", "sport = 8080"), capture_output=True).stdout:
            return app
        time.sleep(0.1)
    sys.exit("the test server did not start")


def watch(client, secs, during=None, script=True, client_n=None):
    """Run nxray on the server while the client makes traffic. Returns nxray's text."""
    tool = subprocess.Popen(["./nxray", *(["-m"] if script else []), "-p", "8080", "-N", SERVER_NS], cwd=HERE, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    first = tool.stderr.readline()
    if "Watching" not in first:
        sys.exit("nxray failed:\n" + first + tool.stderr.read())
    traffic = subprocess.Popen(inside("client", "python3", "workload.py", "client", client, str(secs),
                                      *([str(client_n)] if client_n else [])), cwd=HERE)
    extra = during(traffic) if during else None
    traffic.wait()
    tool.terminate()
    return tool.communicate(timeout=60)[0], extra


def parse(text):
    """(diagnosis, numbers) for the busiest thing nxray saw."""
    best = ("nothing seen", {})
    for line in text.splitlines():
        kind, _, _, cause, nums = line.split("|", 4)
        nums = {k: float(v) for k, v in re.findall(r"(\w+)=([\d.]+)", nums)}
        if kind == "listen":
            return cause, nums
        if nums["samples"] >= best[1].get("samples", 0):
            best = (cause, nums)
    return best
