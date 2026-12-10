// SPDX-License-Identifier: GPL-2.0
//
// Network X-ray kernel side. BCC compiles this file with clang into BPF
// bytecode at startup, the in-kernel verifier checks it, and it is attached
// to tracepoints.
//
// Why tracepoints instead of kprobes: a tracepoint is a stable hook that the
// kernel developers placed on purpose (TRACE_EVENT in include/trace/events/).
// Its argument layout is published in /sys/kernel/tracing/events/<cat>/<name>/format,
// and BCC generates the `args` struct from that file. A kprobe attaches to an
// arbitrary function, which can be renamed or inlined between kernel versions.
//
// Every probe writes one fixed-size `struct event` into a BPF ring buffer.
// The ring buffer (kernel 5.8+) is a single MPSC buffer shared by all CPUs.
// Unlike the older per-CPU perf buffer, events from different CPUs stay in
// order and memory is not wasted per CPU.

#include <uapi/linux/ptrace.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <net/sock.h>
#include <net/net_namespace.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/in.h>

// Only for building against older headers than the running kernel: the
// 6.10+ tcp_send_reset format names an enum the old headers lack.
#ifdef NEED_SK_RST_REASON_ENUM
enum sk_rst_reason { SK_RST_REASON_PLACEHOLDER };
#endif

// Struct offsets used for raw reads. They default to the layout in the kernel
// headers BCC compiles against. The loader can override them with -D flags
// when the headers do not match the running kernel exactly.
#ifndef OFF_SKB_HEAD
#define OFF_SKB_HEAD offsetof(struct sk_buff, head)
#endif
#ifndef OFF_SKB_NH
#define OFF_SKB_NH offsetof(struct sk_buff, network_header)
#endif
#ifndef OFF_SKB_DEV
#define OFF_SKB_DEV offsetof(struct sk_buff, dev)
#endif
#ifndef OFF_SKB_SK
#define OFF_SKB_SK offsetof(struct sk_buff, sk)
#endif
#ifndef OFF_DEV_NET
#define OFF_DEV_NET offsetof(struct net_device, nd_net)
#endif
#ifndef OFF_SK_NET
#define OFF_SK_NET offsetof(struct sock, __sk_common.skc_net)
#endif
#ifndef OFF_NET_INUM
#define OFF_NET_INUM offsetof(struct net, ns.inum)
#endif

#define EV_PROBE  1   // tcp:tcp_probe          (per incoming segment on an established socket)
#define EV_RETX   2   // tcp:tcp_retransmit_skb (a segment was sent again)
#define EV_STATE  3   // sock:inet_sock_set_state (TCP state machine transition)
#define EV_RST_TX 4   // tcp:tcp_send_reset     (we sent a RST)
#define EV_RST_RX 5   // tcp:tcp_receive_reset  (peer sent us a RST)
#define EV_DROP   6   // skb:kfree_skb          (a packet was freed as a drop)

// Flat layout on purpose: the Python side mirrors it with ctypes, and a flat
// struct with natural alignment is the easiest thing to keep in sync.
struct event {
    u64 ts_ns;
    u64 location;      // EV_DROP: kernel address of the function that dropped
    u32 type;
    u32 pid;
    u32 saddr;         // IPv4 addresses in network byte order
    u32 daddr;
    u16 sport;         // ports in host byte order
    u16 dport;
    u32 srtt_us;
    u32 snd_cwnd;      // congestion window, in segments
    u32 ssthresh;
    u32 snd_wnd;       // peer's advertised receive window, in bytes
    u32 rcv_wnd;
    u32 snd_una;       // oldest unacknowledged sequence number
    u32 reason;        // EV_DROP: enum skb_drop_reason
    u16 oldstate;
    u16 newstate;
    u8  tcpflags;      // EV_DROP: TCP flags byte of the dropped segment
    u8  pad[3];
    char comm[16];
};

struct cfg {
    u32 netns;         // only report drops and sockets in this network namespace (0 = all)
    u16 port;          // only report this port (0 = all)
    u16 pad;
};

BPF_RINGBUF_OUTPUT(events, 64);     // 64 pages = 256 KiB
BPF_ARRAY(config, struct cfg, 1);   // written by userspace before attaching

static __always_inline struct cfg *get_cfg(void)
{
    int zero = 0;
    return config.lookup(&zero);
}

static __always_inline int port_ok(struct cfg *c, u16 sport, u16 dport)
{
    return c->port == 0 || c->port == sport || c->port == dport;
}

// Network namespaces: every socket and every net_device belongs to a
// `struct net`, and each namespace has a unique inode number (ns.inum, the same
// number `ls -l /proc/self/ns/net` shows). Tracepoints are global, so without
// this filter we would also see drops inside the lab's "router" and "peer"
// namespaces, which in this tool represent other machines.
static __always_inline u32 inum_of_net(void *net)
{
    u32 inum = 0;
    if (net)
        bpf_probe_read_kernel(&inum, sizeof(inum), net + OFF_NET_INUM);
    return inum;
}

static __always_inline u32 netns_of_sk(void *sk)
{
    void *net = NULL;
    if (!sk)
        return 0;
    bpf_probe_read_kernel(&net, sizeof(net), sk + OFF_SK_NET);
    return inum_of_net(net);
}

static __always_inline int netns_ok(struct cfg *c, u32 inum)
{
    // inum == 0 means "could not tell": let it through, userspace filters by IP.
    return c->netns == 0 || inum == 0 || inum == c->netns;
}

static __always_inline void fill_common(struct event *e, u32 type)
{
    __builtin_memset(e, 0, sizeof(*e));   // ring buffer memory is not zeroed
    e->ts_ns = bpf_ktime_get_ns();
    e->type = type;
    // pid/comm are only meaningful in process context (connect(), send()).
    // In softirq context they belong to whatever task happened to be running.
    e->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

// ---------------------------------------------------------------------------
// tcp:tcp_probe fires in tcp_rcv_established() for every segment that arrives
// on an established socket. On a sender, those segments are ACKs, so each
// event is a fresh view of the sender's congestion state:
//   srtt     smoothed RTT (kernel keeps srtt_us << 3; the tracepoint shifts it back)
//   snd_cwnd how many segments TCP may have in flight (sender-side limit)
//   snd_wnd  how many bytes the receiver says it has room for (receiver-side limit)
// When snd_wnd hits 0 the receiver's socket buffer is full: the app is not
// calling recv() fast enough. That is the "zero window" condition.
TRACEPOINT_PROBE(tcp, tcp_probe)
{
    if (args->family != AF_INET)
        return 0;
    struct cfg *c = get_cfg();
    if (!c || !port_ok(c, args->sport, args->dport))
        return 0;
    // No skaddr in this tracepoint on older kernels, so no netns filter here;
    // userspace drops events whose saddr is not one of this host's addresses.

    struct event *e = events.ringbuf_reserve(sizeof(struct event));
    if (!e)
        return 0;
    fill_common(e, EV_PROBE);
    // saddr/daddr hold a struct sockaddr_in: family(2) port(2) addr(4).
    bpf_probe_read_kernel(&e->saddr, 4, &args->saddr[4]);
    bpf_probe_read_kernel(&e->daddr, 4, &args->daddr[4]);
    e->sport = args->sport;
    e->dport = args->dport;
    e->srtt_us = args->srtt;
    e->snd_cwnd = args->snd_cwnd;
    e->ssthresh = args->ssthresh;
    e->snd_wnd = args->snd_wnd;
    e->rcv_wnd = args->rcv_wnd;
    e->snd_una = args->snd_una;
    events.ringbuf_submit(e, 0);
    return 0;
}

// tcp:tcp_retransmit_skb fires each time TCP sends a segment again, after an
// RTO timeout or after fast retransmit (3 duplicate ACKs / SACK). Retransmits
// are the sender's only evidence of loss: it never sees the dropped packet.
TRACEPOINT_PROBE(tcp, tcp_retransmit_skb)
{
    if (args->family != AF_INET)
        return 0;
    struct cfg *c = get_cfg();
    if (!c || !port_ok(c, args->sport, args->dport))
        return 0;
    if (!netns_ok(c, netns_of_sk((void *)args->skaddr)))
        return 0;

    struct event *e = events.ringbuf_reserve(sizeof(struct event));
    if (!e)
        return 0;
    fill_common(e, EV_RETX);
    bpf_probe_read_kernel(&e->saddr, 4, args->saddr);
    bpf_probe_read_kernel(&e->daddr, 4, args->daddr);
    e->sport = args->sport;
    e->dport = args->dport;
    e->newstate = args->state;
    events.ringbuf_submit(e, 0);
    return 0;
}

// sock:inet_sock_set_state fires on every TCP state transition
// (CLOSE -> SYN_SENT -> ESTABLISHED -> FIN_WAIT1 ...). It creates and closes
// rows in the connection table. A SYN_SENT -> CLOSE transition right after a
// RST means the connection was refused.
TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->family != AF_INET || args->protocol != IPPROTO_TCP)
        return 0;
    struct cfg *c = get_cfg();
    if (!c || !port_ok(c, args->sport, args->dport))
        return 0;
    if (!netns_ok(c, netns_of_sk((void *)args->skaddr)))
        return 0;

    struct event *e = events.ringbuf_reserve(sizeof(struct event));
    if (!e)
        return 0;
    fill_common(e, EV_STATE);
    bpf_probe_read_kernel(&e->saddr, 4, args->saddr);
    bpf_probe_read_kernel(&e->daddr, 4, args->daddr);
    e->sport = args->sport;
    e->dport = args->dport;
    e->oldstate = args->oldstate;
    e->newstate = args->newstate;
    events.ringbuf_submit(e, 0);
    return 0;
}

// tcp:tcp_send_reset. The format of this tracepoint changed in kernel 6.10
// (ports moved into sockaddr structs). The loader checks the format file and
// defines RST_SOCKADDR on newer kernels.
TRACEPOINT_PROBE(tcp, tcp_send_reset)
{
    struct cfg *c = get_cfg();
    if (!c)
        return 0;
    u16 sport, dport;
    u32 saddr = 0, daddr = 0;
#ifdef RST_SOCKADDR
    u16 fam = 0, sp = 0, dp = 0;
    bpf_probe_read_kernel(&fam, 2, &args->saddr[0]);
    if (fam != AF_INET)
        return 0;
    bpf_probe_read_kernel(&sp, 2, &args->saddr[2]);
    bpf_probe_read_kernel(&dp, 2, &args->daddr[2]);
    sport = __builtin_bswap16(sp);   // sockaddr ports are network byte order
    dport = __builtin_bswap16(dp);
    bpf_probe_read_kernel(&saddr, 4, &args->saddr[4]);
    bpf_probe_read_kernel(&daddr, 4, &args->daddr[4]);
#else
    if (args->family != AF_INET)
        return 0;
    sport = args->sport;
    dport = args->dport;
    bpf_probe_read_kernel(&saddr, 4, args->saddr);
    bpf_probe_read_kernel(&daddr, 4, args->daddr);
#endif
    if (!port_ok(c, sport, dport))
        return 0;
    if (!netns_ok(c, netns_of_sk((void *)args->skaddr)))
        return 0;

    struct event *e = events.ringbuf_reserve(sizeof(struct event));
    if (!e)
        return 0;
    fill_common(e, EV_RST_TX);
    e->saddr = saddr;
    e->daddr = daddr;
    e->sport = sport;
    e->dport = dport;
    events.ringbuf_submit(e, 0);
    return 0;
}

// tcp:tcp_receive_reset fires in tcp_reset() when a valid RST arrives.
TRACEPOINT_PROBE(tcp, tcp_receive_reset)
{
    if (args->family != AF_INET)
        return 0;
    struct cfg *c = get_cfg();
    if (!c || !port_ok(c, args->sport, args->dport))
        return 0;
    if (!netns_ok(c, netns_of_sk((void *)args->skaddr)))
        return 0;

    struct event *e = events.ringbuf_reserve(sizeof(struct event));
    if (!e)
        return 0;
    fill_common(e, EV_RST_RX);
    bpf_probe_read_kernel(&e->saddr, 4, args->saddr);
    bpf_probe_read_kernel(&e->daddr, 4, args->daddr);
    e->sport = args->sport;
    e->dport = args->dport;
    events.ringbuf_submit(e, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// skb:kfree_skb fires when the kernel frees a packet because it was dropped
// (a normal free after successful delivery goes through consume_skb instead).
// Since 5.17 it carries `reason` (enum skb_drop_reason: NO_SOCKET,
// NETFILTER_DROP, QDISC_DROP, TCP_CSUM, SOCKET_RCVBUFF, ...) and `location`,
// the return address inside the function that dropped the packet. Those two
// fields answer "who dropped my packet and why" without guessing.
//
// The tracepoint has no addresses or ports, so we parse the headers ourselves:
// skb->head is the start of the packet buffer and skb->network_header is the
// offset of the IP header inside it.
TRACEPOINT_PROBE(skb, kfree_skb)
{
    if (args->protocol != 0x0800)   // ETH_P_IP; the tracepoint already ntohs()'d it
        return 0;
    if (args->reason < 2)           // 0 NOT_DROPPED_YET, 1 CONSUMED: not drops
        return 0;
    struct cfg *c = get_cfg();
    if (!c)
        return 0;

    void *skb = (void *)args->skbaddr;

    // Which namespace was this packet in? Prefer the device, fall back to the socket.
    void *dev = NULL, *net = NULL, *sk = NULL;
    u32 inum = 0;
    bpf_probe_read_kernel(&dev, sizeof(dev), skb + OFF_SKB_DEV);
    if (dev) {
        bpf_probe_read_kernel(&net, sizeof(net), dev + OFF_DEV_NET);
        inum = inum_of_net(net);
    } else {
        bpf_probe_read_kernel(&sk, sizeof(sk), skb + OFF_SKB_SK);
        inum = netns_of_sk(sk);
    }
    if (!netns_ok(c, inum))
        return 0;

    unsigned char *head = NULL;
    u16 nh = 0;
    bpf_probe_read_kernel(&head, sizeof(head), skb + OFF_SKB_HEAD);
    bpf_probe_read_kernel(&nh, sizeof(nh), skb + OFF_SKB_NH);
    if (!head || nh == 0xffff)      // network header not set yet
        return 0;

    struct iphdr ip = {};
    if (bpf_probe_read_kernel(&ip, sizeof(ip), head + nh) != 0)
        return 0;
    if (ip.version != 4 || ip.protocol != IPPROTO_TCP)
        return 0;

    // TCP header starts after the IP header (ihl is in 32-bit words).
    unsigned char *th = head + nh + ip.ihl * 4;
    u16 ports[2] = {};
    u8 flags = 0;
    bpf_probe_read_kernel(ports, sizeof(ports), th);
    bpf_probe_read_kernel(&flags, 1, th + 13);
    u16 sport = __builtin_bswap16(ports[0]);
    u16 dport = __builtin_bswap16(ports[1]);
    if (!port_ok(c, sport, dport))
        return 0;

    struct event *e = events.ringbuf_reserve(sizeof(struct event));
    if (!e)
        return 0;
    fill_common(e, EV_DROP);
    e->saddr = ip.saddr;
    e->daddr = ip.daddr;
    e->sport = sport;
    e->dport = dport;
    e->reason = args->reason;
    e->location = (u64)args->location;
    e->tcpflags = flags;
    events.ringbuf_submit(e, 0);
    return 0;
}
