# Network X-Ray

Network X-Ray (`nxray`) tells you **why a TCP connection is slow**. It watches connections from inside the Linux kernel with eBPF, names the likely cause, and shows the evidence.

![Demo: a healthy connection, then two slow ones. nxray blames packet loss for the first and a slow server application for the second](demo.gif)

*Two requests that feel equally slow, with two different causes. Recorded from `demo.py`, with the waiting time cut.*

A report looks like this:

```text
CONNECTION  10.0.2.2:8080 <- 10.0.1.2:53452
DIAGNOSIS   Slow server application
EVIDENCE    App took 121 ms on average to reply (worst 122 ms)
            Round trip 8.7 ms average, 0 resent (0 needlessly), app reply 121.1 ms
RULED OUT   firewall, slow reader, bufferbloat, packet loss
```

## The problem

A request takes two seconds. The app, the machine or the network could be at fault, and to the user they all look the same. Finding out usually means running `ss`, `tcpdump` and application logs side by side and working out the answer by hand.

`nxray` does that comparison itself. It can report six causes:

| Diagnosis | Main evidence |
| --- | --- |
| Packet loss on the path | Segments resent that the other side really was missing, with no local drop to explain them |
| Bufferbloat | Average round trip time far above its minimum |
| Local firewall drop | Packets dropped on this machine with the kernel's netfilter drop reason |
| Slow server application | Long gap between the app receiving a request and sending the reply |
| Receiver too slow | The other side has no room for more data for much of the connection |
| Accept queue full | Connection attempts arriving while the listening socket's queue is over its limit |

It can also answer "healthy" or "unknown (not enough data)".

## Results

Measured on Ubuntu 24.04 (kernel 6.8) in a 2-core VirtualBox VM.

### Accuracy

Each run creates one known fault with random severity and checks what `nxray` says. The thresholds were set using 70 tuning runs, then fixed before these 210 separate runs.

| Real cause | Runs | Named correctly |
| --- | ---: | ---: |
| Packet loss (1 to 10%) | 30 | 30 |
| Bufferbloat (5 to 20 Mbit/s link with a deep queue) | 30 | 30 |
| Firewall dropping 5 to 30% of packets | 30 | 30 |
| Slow application (0.15 to 0.8 s per reply) | 30 | 30 |
| Slow receiver | 30 | 30 |
| Accept queue full | 30 | 30 |
| **All faults** | **180** | **180** |
| Healthy (2 to 40 ms delay) | 30 | 30 (0 false alarms) |

A perfect score here means the faults are easy to tell apart **in this lab**. It doesn't mean `nxray` is always right on real networks. See [Limits](#limits).

Raw data: [`results-test.csv`](results-test.csv), [`results-tune.csv`](results-tune.csv).

### Overhead

Client and server share one CPU core that is always busy, so any extra work shows up as lost speed. This is close to the worst case for a bulk transfer. 15 rounds of 3 seconds.

| Mode | Large transfer | Change (median, middle half of rounds) |
| --- | ---: | ---: |
| `nxray` off | 10.42 Gbit/s | |
| `nxray` on, totals kept in the kernel | 8.71 Gbit/s | -19.5% (-26.1% to -6.1%) |
| `nxray -E`, every event sent to user space | 2.18 Gbit/s | -80.6% (-85.9% to -77.2%) |

- **Keeping totals in the kernel gave 4 times the throughput** of sending every event to user space.
- With tiny messages, the kernel counted 1.35 µs per round trip inside the probes, about 3% of the total time. That figure leaves out the cost of entering and leaving each probe, which is part of why the measured slowdown above is larger. VM noise is another part.
- Speeds for the tiny-message test are not reported: they varied by 24% between rounds even without `nxray`.

Raw data: [`results-overhead.csv`](results-overhead.csv).

## Try it

You need Ubuntu 24.04 on x86-64, in a VM or on a real machine.

```bash
git clone https://github.com/Aaryaman019/network-xray
cd network-xray
./setup.sh              # installs clang, libbpf, bpftool and the test tools
make
sudo python3 demo.py    # two equally slow requests, two different causes
```

Watch your own machine:

```bash
sudo ./nxray                # every IPv4 TCP connection, until Ctrl+C
sudo ./nxray -t 10 -p 443   # 10 seconds, only port 443
```

Repeat the measurements:

```bash
sudo python3 check.py              # each fault once, about 2 minutes
sudo python3 evaluate.py test 30   # the accuracy table, about 30 minutes
sudo python3 overhead.py           # the overhead table, about 7 minutes
```

`evaluate.py` continues from `results-test.csv` if it exists. Move that file away to start from zero.

## How it works

```text
 KERNEL                                               USER SPACE
 tcp_rcv_established   round trip time, windows  \
 tcp_retransmit_skb    resends                    \
 kfree_skb             drops and their reason      >  maps with running  -->  nxray.c     reads the totals
 tcp_recvmsg/sendmsg   app reply time             /   totals for each         diagnose.c  applies the rules
 tcp_conn_request      accept queue length       /    connection
 inet_sock_set_state   open and close           /
```

1. **Observe.** Small eBPF programs run when TCP opens, receives, resends or drops something.
2. **Combine.** They update one record per connection in a kernel map, so user space isn't woken for each packet.
3. **Diagnose.** `nxray` reads the records and compares them with a short list of rules in [`diagnose.c`](diagnose.c).

Two details that mattered:

- **Not every resend means loss.** In an early version, a slow app was reported as packet loss. TCP had resent segments that the other side already had, most likely because the VM paused for a moment. `nxray` now subtracts resends that the receiver reported as duplicates (DSACK), using the kernel's `dsack_dups` counter.
- **Drop reason codes differ between kernel versions.** `nxray` uses CO-RE to look up the netfilter code when it loads, instead of fixing a number at compile time.

### The lab

Three network namespaces on one machine act as client, router and server:

```text
client (10.0.1.2)  --  router  --  server (10.0.2.2)
                       netem        nxray watches here
```

All namespaces share one kernel, so probes could also see drops inside the simulated router, which a real user never could. `nxray` only accepts events from the server's namespace, so it has to infer loss on the path from TCP's behaviour.

## Limits

- **Lab results only.** The faults are artificial, one at a time, over virtual links. Two faults at once are reported ("also seen") but not scored.
- **The sample is finite.** With 180 of 180 correct, the true rate for faults like these could still be as low as about 98%. With 30 healthy runs, a small false alarm rate could go unnoticed.
- **IPv4 and TCP only**, on one machine. It was tested only on kernel 6.8, x86-64.
- **Slow applications are detected on the server side.** On connections this machine opened, `nxray` can't tell a slow remote app from other delays.
- **For connections that were already open** when `nxray` starts, it guesses that the side with the lower port is the server.
- **An app that is meant to wait**, such as one using long polling, will look slow.
- **Overhead is relative.** Virtual links aren't real network cards, so these numbers say nothing about line rate.

## Related tools

[retis](https://github.com/retis-org/retis) and [pwru](https://github.com/cilium/pwru) trace packets through the kernel in far more detail and leave the interpretation to you. `nxray` collects much less, but gives an answer and measures how often that answer is right.

## Earlier version

The first version was written in Python with BCC and is kept under the tag [`v1`](https://github.com/Aaryaman019/network-xray/tree/v1). It has a live terminal screen and two diagnoses this version doesn't: nothing listening on the port, and loss in a local queue. Its accuracy was not measured.

## Files

| File | What it does |
| --- | --- |
| `nxray.bpf.c` | The eBPF programs that run in the kernel |
| `nxray.c`, `nxray.h` | Loads them, reads the totals, prints the report |
| `diagnose.c`, `diagnose.h` | The rules and their thresholds |
| `lab.sh`, `faults.py`, `workload.py` | The simulated network, its faults and its traffic |
| `demo.py`, `check.py` | The demo and a quick test of each fault |
| `evaluate.py`, `overhead.py`, `bench.c` | The accuracy and overhead measurements |
| `experiments/` | The first `bpftrace` version of each signal |

## License

GPL-2.0. See [`LICENSE`](LICENSE).
