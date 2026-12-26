// Kernel side of Network X-Ray: small programs that run when TCP does something.
// They only keep running totals in maps, so user space is not woken for every packet.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "nxray.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
#define ETH_P_IP 0x0800

const volatile __u32 target_netns = 0;	// only watch this network namespace
const volatile __u16 target_port = 0;	// 0 = every port
const volatile bool send_events = false;	// -E: also send every event to user space

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 << 20);
} events SEC(".maps");
__u64 events_lost = 0;

// When send_events is off, the verifier removes this code completely
static __always_inline void send_event(struct sock *sk, __u32 type, __u32 rtt_us)
{
	struct nx_event *e;

	if (!send_events)
		return;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__sync_fetch_and_add(&events_lost, 1);
		return;
	}
	e->sock = (__u64)sk;
	e->time_ns = bpf_ktime_get_ns();
	e->type = type;
	e->rtt_us = rtt_us;
	bpf_ringbuf_submit(e, 0);
}

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);	// oldest entries are recycled when full
	__uint(max_entries, 16384);
	__type(key, struct nx_flow);
	__type(value, struct nx_conn);
} conns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct nx_flow);
	__type(value, struct nx_listener);
} listeners SEC(".maps");

static __always_inline bool wanted_port(__u16 a, __u16 b)
{
	return !target_port || a == target_port || b == target_port;
}

// Fill in the flow of a socket. Returns false if we are not watching it.
// These programs get typed kernel pointers, so fields can be read directly: no helper call per field.
static __always_inline bool flow_from_sock(struct sock *sk, struct nx_flow *f)
{
	if (sk->__sk_common.skc_family != AF_INET || sk->__sk_common.skc_net.net->ns.inum != target_netns)
		return false;
	f->laddr = sk->__sk_common.skc_rcv_saddr;
	f->raddr = sk->__sk_common.skc_daddr;
	f->lport = sk->__sk_common.skc_num;
	f->rport = bpf_ntohs(sk->__sk_common.skc_dport);
	return wanted_port(f->lport, f->rport);
}

static __always_inline struct nx_conn *new_conn(struct nx_flow *f, bool is_server, bool established)
{
	struct nx_conn c = {};

	c.start_ns = c.last_ns = bpf_ktime_get_ns();
	c.is_server = is_server;
	c.established = established;
	bpf_map_update_elem(&conns, f, &c, BPF_ANY);
	return bpf_map_lookup_elem(&conns, f);
}

static __always_inline struct nx_conn *get_conn(struct sock *sk)
{
	struct nx_flow f = {};
	struct nx_conn *c;

	if (!flow_from_sock(sk, &f))
		return NULL;
	c = bpf_map_lookup_elem(&conns, &f);
	if (c)
		return c;
	if (sk->__sk_common.skc_state != TCP_ESTABLISHED)
		return NULL;
	// Opened before we started. Guess the role: servers normally use the lower port.
	return new_conn(&f, f.lport < f.rport, true);
}

// A TCP socket changed state: note new and closed connections
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_state, struct sock *sk, int oldstate, int newstate)
{
	struct nx_flow f = {};
	struct nx_conn *c;

	if (sk->sk_protocol != IPPROTO_TCP || !flow_from_sock(sk, &f))
		return 0;
	if (newstate == TCP_ESTABLISHED) {
		c = bpf_map_lookup_elem(&conns, &f);
		if (c && !c->established) {	// had been blocked earlier, now open
			c->established = 1;
			c->is_server = oldstate == TCP_SYN_RECV;
		} else {
			new_conn(&f, oldstate == TCP_SYN_RECV, true);
		}
	} else if (newstate == TCP_CLOSE) {
		c = bpf_map_lookup_elem(&conns, &f);
		if (c) {
			c->closed = 1;
			c->last_ns = bpf_ktime_get_ns();
		}
	}
	return 0;
}

// TCP is sending something again because it seems lost
SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(on_retransmit, struct sock *sk)
{
	struct nx_conn *c = get_conn(sk);

	if (c)
		__sync_fetch_and_add(&c->retransmits, 1);
	return 0;
}

// The kernel threw a packet away. Match it to a connection using its headers.
SEC("tp_btf/kfree_skb")
int BPF_PROG(on_drop, struct sk_buff *skb, void *location, enum skb_drop_reason reason)
{
	struct net_device *dev;
	struct nx_flow in = {}, out = {};
	struct iphdr ip;
	struct tcphdr tcp;
	struct nx_conn *c;
	struct sock *sk;
	unsigned char *head;
	__u32 netns = 0;
	__u16 nh;
	bool firewall;

	if (BPF_CORE_READ(skb, protocol) != bpf_htons(ETH_P_IP))
		return 0;
	dev = BPF_CORE_READ(skb, dev);
	sk = BPF_CORE_READ(skb, sk);
	if (dev)
		netns = BPF_CORE_READ(dev, nd_net.net, ns.inum);
	else if (sk)
		netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	if (netns != target_netns)
		return 0;

	head = BPF_CORE_READ(skb, head);
	nh = BPF_CORE_READ(skb, network_header);
	if (bpf_probe_read_kernel(&ip, sizeof(ip), head + nh) || ip.version != 4 || ip.protocol != IPPROTO_TCP)
		return 0;
	if (bpf_probe_read_kernel(&tcp, sizeof(tcp), head + nh + ip.ihl * 4))
		return 0;

	in.laddr = ip.daddr;		// packet coming in: we are the destination
	in.raddr = ip.saddr;
	in.lport = bpf_ntohs(tcp.dest);
	in.rport = bpf_ntohs(tcp.source);
	out.laddr = in.raddr;		// packet going out: we are the source
	out.raddr = in.laddr;
	out.lport = in.rport;
	out.rport = in.lport;
	if (!wanted_port(in.lport, in.rport))
		return 0;

	// The numeric code differs between kernels, so CO-RE fills in the right one at load time
	firewall = reason == bpf_core_enum_value(enum skb_drop_reason, SKB_DROP_REASON_NETFILTER_DROP);

	c = bpf_map_lookup_elem(&conns, &in);
	if (!c) {
		c = bpf_map_lookup_elem(&conns, &out);
		if (!c && firewall && tcp.syn && !tcp.ack)	// blocked before it could open
			c = new_conn(sk ? &out : &in, !sk, false);
	}
	if (!c)
		return 0;
	if (firewall)
		__sync_fetch_and_add(&c->fw_drops, 1);
	else
		__sync_fetch_and_add(&c->other_drops, 1);
	c->last_drop_reason = reason;
	c->last_ns = bpf_ktime_get_ns();
	return 0;
}

// A packet was processed on an open connection: read TCP's own measurements
SEC("fexit/tcp_rcv_established")
int BPF_PROG(on_receive, struct sock *sk)
{
	struct tcp_sock *tp;
	struct nx_conn *c = get_conn(sk);
	__u64 now;
	__u32 srtt;

	if (!c || !(tp = bpf_skc_to_tcp_sock(sk)))
		return 0;
	now = bpf_ktime_get_ns();
	c->last_ns = now;
	c->segs_out = tp->data_segs_out;
	c->needless = tp->dsack_dups;

	srtt = tp->srtt_us >> 3;		// the kernel stores it times 8
	send_event(sk, 1, srtt);
	if (srtt) {
		c->rtt_last_us = srtt;
		c->rtt_sum_us += srtt;
		c->rtt_samples++;
		if (srtt > c->rtt_max_us)
			c->rtt_max_us = srtt;
		c->rtt_min_us = tp->rtt_min.s[0].v;
	}

	// Less than one full segment of room means the other side is not reading
	if (tp->snd_wnd < tp->mss_cache) {
		if (!c->zwin_since_ns)
			c->zwin_since_ns = now;
	} else if (c->zwin_since_ns) {
		c->zwin_ns += now - c->zwin_since_ns;
		c->zwin_since_ns = 0;
	}
	return 0;
}

// The app received data: start the stopwatch
SEC("fexit/tcp_recvmsg")
int BPF_PROG(on_app_recv, struct sock *sk, struct msghdr *msg, size_t len, int flags, int *addr_len, int ret)
{
	struct nx_conn *c;

	if (ret > 0 && (c = get_conn(sk))) {
		c->request_ns = bpf_ktime_get_ns();
		send_event(sk, 2, 0);
	}
	return 0;
}

// The app is sending: stop the stopwatch
SEC("fentry/tcp_sendmsg")
int BPF_PROG(on_app_send, struct sock *sk)
{
	struct nx_conn *c = get_conn(sk);
	__u64 us;

	if (!c)
		return 0;
	send_event(sk, 3, 0);
	if (!c->request_ns)
		return 0;
	us = (bpf_ktime_get_ns() - c->request_ns) / 1000;
	c->request_ns = 0;
	c->app_sum_us += us;
	c->app_replies++;
	if (us > c->app_max_us)
		c->app_max_us = us;
	return 0;
}

// Someone wants to connect: is the listening socket's queue already full?
SEC("fentry/tcp_conn_request")
int BPF_PROG(on_connect_request, struct request_sock_ops *rsk_ops, const struct tcp_request_sock_ops *af_ops,
	     struct sock *sk)
{
	struct nx_flow f = {};
	struct nx_listener zero = {}, *l;

	if (!flow_from_sock(sk, &f))
		return 0;
	l = bpf_map_lookup_elem(&listeners, &f);
	if (!l) {
		bpf_map_update_elem(&listeners, &f, &zero, BPF_NOEXIST);
		l = bpf_map_lookup_elem(&listeners, &f);
		if (!l)
			return 0;
	}
	l->queue = sk->sk_ack_backlog;
	l->queue_max = sk->sk_max_ack_backlog;
	__sync_fetch_and_add(&l->syns, 1);
	if (l->queue > l->queue_max)
		__sync_fetch_and_add(&l->full, 1);
	return 0;
}
