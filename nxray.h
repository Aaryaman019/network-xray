/* Data shared between the kernel side (nxray.bpf.c) and the normal program (nxray.c) */
#ifndef NXRAY_H
#define NXRAY_H

/* One connection, seen from this machine. IPs and ports: IPs in network order, ports in host order. */
struct nx_flow {
	__u32 laddr, raddr;	/* local and remote IP */
	__u16 lport, rport;	/* local and remote port */
};

/* Running totals for one connection */
struct nx_conn {
	__u64 start_ns, last_ns;	/* first and latest activity */
	__u64 rtt_sum_us, rtt_samples;	/* for the average round trip time */
	__u32 rtt_last_us, rtt_max_us, rtt_min_us;
	__u32 retransmits;		/* segments sent again */
	__u32 needless;			/* resends the other side already had (DSACK) */
	__u32 segs_out;			/* data segments sent */
	__u32 fw_drops;			/* dropped by this machine's firewall */
	__u32 other_drops;		/* dropped by this machine for another reason */
	__u32 last_drop_reason;
	__u64 request_ns;		/* when the app last received data, 0 once it replied */
	__u64 app_sum_us, app_replies;	/* time the app took to reply */
	__u64 app_max_us;
	__u64 zwin_since_ns, zwin_ns;	/* time the other side had no room for data */
	__u8  is_server;		/* 1 if the other side opened the connection */
	__u8  established;		/* 0 if it was blocked before opening */
	__u8  closed;
	__u8  pad;
};

/* One listening socket */
struct nx_listener {
	__u64 syns;		/* connection attempts */
	__u64 full;		/* attempts that arrived while the accept queue was full */
	__u32 queue, queue_max;	/* latest queue length and its limit */
};

/* Only used with -E, which reports every single event (to measure what that costs) */
struct nx_event {
	__u64 sock, time_ns;
	__u32 type, rtt_us;
};

#endif
