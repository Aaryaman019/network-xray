# Network X-ray

An eBPF tool that watches every TCP connection on a Linux host from inside the kernel and tells you **why** a connection is slow or failing, with the kernel evidence behind each answer.

It hooks five TCP tracepoints and `kfree_skb` (the kernel's packet-drop tracepoint), keeps a live per-connection table of RTT, congestion window, receive window, retransmits and drops, and runs six diagnosis rules over the last 5 seconds of each connection:

| Verdict | Kernel evidence |
|---|---|
| **Nothing listening** | `kfree_skb` reason `NO_SOCKET` on an incoming SYN (server side), or RST received in `SYN_SENT` followed by `SYN_SENT -> CLOSE` (client side) |
| **Firewall drop** | `kfree_skb` reason `NETFILTER_DROP`, with the kernel function that dropped it |
| **Loss in a local qdisc** | retransmits + the `tc` drop counter rising on the interface the connection routes through |
| **Loss on the network path** | retransmits with **no** local drop of any kind |
| **Bufferbloat** | `srtt > 2 x min_rtt` (and at least 5 ms more), with no retransmits |
| **Receiver-limited** | the peer advertises a zero receive window (`snd_wnd == 0` in `tcp_probe`) |

Each rule has a fault script that reproduces it, so the whole thing can be demonstrated on one machine.

## Demo

Real output from running the six fault scripts (`faults/run_all.sh`) with `sudo python3 -m netxray --plain` (first two evidence lines of each verdict; this run used the netem-free fallbacks):

```
[10:10:51] 10.77.0.1:59154 -> 10.77.1.2:9999  Connection refused: nothing listening on 10.77.1.2:9999
      - RST received while in SYN_SENT, then SYN_SENT -> CLOSE
      - the remote host is up (it answered) but no process listens on that port
[10:10:51] 10.77.0.1:9998 -> 10.77.1.2:51184  Nothing listening on local port 9998
      - 1 SYN(s) from 10.77.1.2 dropped with reason NO_SOCKET in tcp_v4_rcv
      - the kernel found no socket for this port and answered with RST
[10:11:06] 10.77.0.1:9997 -> 10.77.1.2:49234  Dropped by the local firewall (netfilter)
      - 2 packet(s) dropped with reason NETFILTER_DROP in nft_do_chain
      - a nftables/iptables rule returned DROP for this flow
[10:11:26] 10.77.0.1:40206 -> 10.77.1.2:5201  Packet loss in the local qdisc on xr-h
      - tc: tbf qdisc on xr-h dropped 170 packet(s) in the last 5s
      - 46 retransmit(s) on this connection in the same window
[10:11:58] 10.77.0.1:36908 -> 10.77.1.2:5201  Packet loss on the network path (not on this host)
      - 86 retransmits in 5s (~0.78% of ~11038 segments)
      - no local loss: no kfree_skb loss reasons and qdisc drop counters did not move
[10:12:27] 10.77.0.1:36318 -> 10.77.1.2:5201  Queueing delay (bufferbloat) on the path
      - srtt 111.4 ms vs min_rtt 0.05 ms (2421.7x) with no loss
      - packets wait in an oversized queue at the bottleneck instead of being dropped
[10:12:54] 10.77.0.1:43800 -> 10.77.1.2:5201  Receiver-limited: the app on the other end reads too slowly
      - peer advertised a zero receive window in 1/3 samples
      - its socket buffer is full: the receiving app is not calling recv() fast enough
```

Without `--plain` it runs a full-screen terminal UI: a connections table (process, state, sRTT, min RTT, cwnd, peer window, retransmits, drops, verdict), a drop table grouped by drop reason and kernel function, and a diagnosis panel with the evidence for each verdict.

### Run the demo yourself

Two terminals on the same Linux machine (see setup below):

```bash
# terminal 1
sudo python3 -m netxray

# terminal 2: one fault at a time ...
sudo faults/01_no_listener.sh
sudo faults/02_netfilter_drop.sh
sudo faults/03_qdisc_loss.sh
sudo faults/04_path_loss.sh
sudo faults/05_bufferbloat.sh
sudo faults/06_receiver_limited.sh
# ... or all of them
sudo faults/run_all.sh
sudo faults/lab.sh down      # remove the lab namespaces
```

## How it works

```
 kernel                                              user space (Python)
 ───────────────────────────────────────────         ──────────────────────────────────────────
 tracepoint tcp:tcp_probe          ─┐                collector.py   BCC loads + attaches, polls ring buffer
 tracepoint tcp:tcp_retransmit_skb  │                     │         decodes events (ctypes), resolves
 tracepoint sock:inet_sock_set_state├─► BPF ring  ──►     │         drop reason names + ksym(location)
 tracepoint tcp:tcp_send_reset      │   buffer            ▼
 tracepoint tcp:tcp_receive_reset   │   (256 KiB)    conntrack.py   per-connection state (4-tuple key)
 tracepoint skb:kfree_skb          ─┘                     │
                                                          ▼
 tc -s -j qdisc show  (1 Hz) ───────────────────►    rules.py       5 s feature window -> 6 rules -> verdict
 ip -j route get <peer>  (cached)                         │
                                                          ▼
                                                     ui.py          rich terminal UI  /  --plain log lines
```

- `netxray/bpf/netxray.bpf.c`: the BPF programs. Filtering by port and by network namespace happens in the kernel, so unrelated traffic costs almost nothing in user space.
- `netxray/collector.py`: compiles and loads the BPF code with BCC, writes the config map, reads the ring buffer.
- `netxray/conntrack.py`: folds events into per-connection state: RTT samples, min RTT, retransmit timestamps, drops by reason.
- `netxray/rules.py`: computes features over a 5 s window and evaluates the rules in priority order (direct evidence such as a drop reason beats inference from TCP behaviour).
- `netxray/pollers.py`: `tc` qdisc drop counters, route lookups, local addresses.
- `faults/`: the lab topology and one script per rule.

### Kernel concepts used

- **Tracepoints vs kprobes.** Tracepoints are stable hooks placed by kernel developers (`TRACE_EVENT`). Their layout is published in `/sys/kernel/tracing/events/*/format`, and BCC generates the `args` struct from that file. kprobes attach to any function, but functions get renamed or inlined between versions.
- **`kfree_skb` drop reasons.** Since 5.17 every drop carries an `enum skb_drop_reason` (`NO_SOCKET`, `NETFILTER_DROP`, `QDISC_DROP`, `SOCKET_RCVBUFF`, ...) and the address of the dropping function. The enum is renumbered between kernels, so the names are parsed from the tracepoint's format file at startup, never hardcoded.
- **Parsing packets in BPF.** `kfree_skb` gives only the `sk_buff` pointer. The program reads `skb->head + skb->network_header` to get the IP header, then the TCP header after `ihl * 4` bytes, using `bpf_probe_read_kernel()` because the verifier does not allow direct reads of kernel memory.
- **BPF ring buffer.** One buffer shared by all CPUs (kernel 5.8+), so events keep their global order. The older perf buffer has one buffer per CPU.
- **Network namespaces.** Each socket and device belongs to a `struct net` with a unique inode number. The lab uses namespaces as fake remote machines, and the BPF code drops events from other namespaces. That is what makes "loss on my host" and "loss on the path" distinguishable.
- **TCP signals.** `srtt` (smoothed RTT), `snd_cwnd` (sender's congestion window), and `snd_wnd` (receiver's advertised window). Loss shows up as retransmits. A full queue shows up as rising RTT with no loss. A slow reader shows up as a zero window.
- **qdiscs.** The egress queue in front of a NIC (`netem`, `tbf`, `fq_codel`, ...). Their drops are counted in `tc -s qdisc`. On 6.8 they may reach `kfree_skb` as `NOT_SPECIFIED`, so the counters are the reliable signal.

### Fault lab

```
[this host] xr-h 10.77.0.1 ── 10.77.0.2 xr-r0 [xr-router] xr-r1 10.77.1.1 ── 10.77.1.2 xr-p [xr-peer]
```

| Script | Fault injected |
|---|---|
| `01_no_listener.sh` | connects to closed ports in both directions |
| `02_netfilter_drop.sh` | `nft ... tcp dport 9997 counter drop` on this host's input hook |
| `03_qdisc_loss.sh` | `netem loss 5%` on this host's `xr-h` (falls back to a tail-dropping `tbf` if netem is missing) |
| `04_path_loss.sh` | `netem loss 3%` inside the router namespace (fallback: `nft numgen random` drop in the router) |
| `05_bufferbloat.sh` | 20 Mbit/s `tbf` with a 400 ms queue in the router, plus 10 ms `netem` delay |
| `06_receiver_limited.sh` | peer app reads 20 KB/s from a 16 KB socket buffer |

## Setup: Ubuntu 24.04 VM

eBPF needs a real Linux kernel. WSL and Docker Desktop are not suitable (no matching kernel headers). Use a VM.

**1. Create the VM.** With [Multipass](https://multipass.run) (Windows, macOS, Linux):

```bash
multipass launch 24.04 --name xray --cpus 2 --memory 4G --disk 15G
multipass shell xray
```

Any Ubuntu 24.04 VM (VirtualBox, VMware, a cloud instance) also works.

**2. Install dependencies inside the VM:**

```bash
sudo apt update
sudo apt install -y bpfcc-tools python3-bpfcc python3-rich python3-pytest \
    linux-headers-$(uname -r) linux-modules-extra-$(uname -r) iproute2 nftables git
```

`linux-modules-extra` provides `sch_netem`. If it does not exist for your kernel flavour, skip it: the fault scripts fall back to `tbf`/`nft`.

**3. Get the code and check the machine:**

```bash
git clone https://github.com/Aaryaman019/network-xray.git
cd network-xray
sudo scripts/preflight.sh
```

**4. Run:**

```bash
sudo python3 -m netxray              # full-screen UI, all ports
sudo python3 -m netxray --port 5201  # one port
sudo python3 -m netxray --plain      # log lines, easy to copy
```

**5. Unit tests** (no root, no BPF):

```bash
python3 -m pytest -q
```

### Troubleshooting

- **Compile error mentioning a struct field or `enum sk_rst_reason`.** The kernel headers do not match the running kernel. Install `linux-headers-$(uname -r)`. If they still differ (custom kernels), read the real offsets from BTF:
  ```bash
  sudo apt install dwarves
  export NETXRAY_CFLAGS="$(scripts/btf_offsets.sh) -DNEED_SK_RST_REASON_ENUM"
  sudo -E python3 -m netxray
  ```
- **`ModuleNotFoundError: bcc`.** Use the system `python3` (`/usr/bin/python3`). `python3-bpfcc` is not on PyPI and does not install into a venv.
- **Drop reasons show as numbers.** tracefs is not mounted: `sudo mount -t tracefs nodev /sys/kernel/tracing`.
- To see every raw event: `sudo python3 -m netxray --plain --debug-events`.

## Limits

Tested end to end (all six fault scripts) on kernel 6.18 with BCC 0.29.1 on Ubuntu 24.04 userspace. The primary target is the stock Ubuntu 24.04 kernel (6.8). IPv4 TCP only. Thresholds in `netxray/rules.py` are starting points. Path loss vs. qdisc loss depends on knowing which interface a connection uses (`ip route get`), so policy routing can confuse it.

## License

MIT for the Python code. The BPF program is GPL-2.0, which the kernel requires for the BPF helpers it uses.
