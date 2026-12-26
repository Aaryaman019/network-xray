// Network X-Ray: explains why TCP connections are slow.
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "diagnose.h"
#include "nxray.skel.h"

static volatile sig_atomic_t stop;
static void on_signal(int sig) { (void)sig; stop = 1; }

static int quiet_libbpf(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	return level == LIBBPF_WARN ? vfprintf(stderr, fmt, ap) : 0;
}

static void usage(const char *me)
{
	fprintf(stderr, "usage: sudo %s [-t SECONDS] [-p PORT] [-N NETNS_FILE] [-m] [-E]\n"
		"  -t  stop after this many seconds (default: until Ctrl+C)\n"
		"  -p  only watch this port\n"
		"  -N  watch another network namespace, e.g. /run/netns/nx-server\n"
		"  -m  one line per connection, for scripts\n"
		"  -E  also send every event to this program, to measure what that costs\n", me);
	exit(2);
}

static int on_event(void *ctx, void *data, size_t size)
{
	(void)data; (void)size;
	(*(unsigned long long *)ctx)++;
	return 0;
}

static __u64 now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static const char *addr(__u32 ip, __u16 port, char *buf, size_t n)
{
	char a[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &ip, a, sizeof(a));
	snprintf(buf, n, "%s:%u", a, port);
	return buf;
}

static void show_evidence(enum cause d, const struct nx_conn *c, const struct metrics *m)
{
	switch (d) {
	case FIREWALL:
		printf("%u packets dropped by a netfilter rule on this machine\n", c->fw_drops);
		break;
	case LOSS:
		printf("%u of %u segments lost and resent (%.1f%%), no local drop explains them\n",
		       m->lost, c->segs_out, m->lost_pct);
		break;
	case SLOW_READER:
		printf("Other side had no room for data %.0f%% of the time\n", m->zwin_pct);
		break;
	case BUFFERBLOAT:
		printf("Round trip averages %.0f ms, but can be as low as %.1f ms\n", m->rtt_avg_ms, m->rtt_min_ms);
		break;
	case SLOW_APP:
		printf("App took %.0f ms on average to reply (worst %.0f ms)\n", m->app_avg_ms, m->app_max_ms);
		break;
	default:
		printf("Watched for %.1f s, nothing abnormal\n", m->secs);
	}
}

static void show_conn(const struct nx_flow *f, const struct nx_conn *c, int machine)
{
	struct metrics m = measure(c, now_ns());
	int found[N_CAUSES], n = 0;
	enum cause d = diagnose(c, &m, found);
	char l[32], r[32];

	addr(f->laddr, f->lport, l, sizeof(l));
	addr(f->raddr, f->rport, r, sizeof(r));
	if (machine) {
		printf("conn|%s|%s|%s|rtt_last_ms=%.2f rtt_avg_ms=%.2f rtt_min_ms=%.2f rtt_max_ms=%.2f retrans=%u"
		       " needless=%u lost=%u lost_pct=%.2f fw_drops=%u other_drops=%u zwin_pct=%.1f app_avg_ms=%.2f samples=%llu\n",
		       l, r, cause_id[d], c->rtt_last_us / 1000.0, m.rtt_avg_ms, m.rtt_min_ms, m.rtt_max_ms,
		       c->retransmits, c->needless, m.lost, m.lost_pct, c->fw_drops, c->other_drops, m.zwin_pct, m.app_avg_ms,
		       (unsigned long long)c->rtt_samples);
		return;
	}
	printf("\nCONNECTION  %s %s %s%s\n", l, c->is_server ? "<-" : "->", r, c->established ? "" : "  (never opened)");
	printf("DIAGNOSIS   %s\n", cause_name[d]);
	printf("EVIDENCE    ");
	if (d == UNKNOWN)
		printf("Only %llu round trip samples\n", (unsigned long long)c->rtt_samples);
	else
		show_evidence(d, c, &m);
	if (d != UNKNOWN)
		printf("            Round trip %.1f ms average, %u resent (%u needlessly), app reply %.1f ms\n",
		       m.rtt_avg_ms, c->retransmits, c->needless, m.app_avg_ms);
	for (int i = 0; i < N_CAUSES; i++)
		if (found[i] && i != (int)d)
			printf("ALSO SEEN   %s\n", cause_name[i]);
	if (d == UNKNOWN)
		return;
	printf("RULED OUT   ");
	for (int i = 0; i < N_CAUSES; i++)
		if (!found[i])
			printf("%s%s", n++ ? ", " : "", cause_id[i]);
	printf("\n");
}

static void show_listener(const struct nx_flow *f, const struct nx_listener *l, int machine)
{
	char a[32];

	if (!l->full)
		return;
	addr(f->laddr, f->lport, a, sizeof(a));
	if (machine) {
		printf("listen|%s||%s|full=%llu syns=%llu queue=%u limit=%u\n", a, cause_id[ACCEPT_FULL],
		       (unsigned long long)l->full, (unsigned long long)l->syns, l->queue, l->queue_max);
		return;
	}
	printf("\nLISTENING   %s\nDIAGNOSIS   %s\n", a, cause_name[ACCEPT_FULL]);
	printf("EVIDENCE    %llu of %llu connection attempts found the queue full (%u waiting, limit %u)\n",
	       (unsigned long long)l->full, (unsigned long long)l->syns, l->queue, l->queue_max);
}

int main(int argc, char **argv)
{
	const char *netns = "/proc/self/ns/net";
	int opt, secs = 0, port = 0, machine = 0, every = 0, err, shown = 0;
	unsigned long long n_events = 0;
	struct ring_buffer *rb = NULL;
	struct nx_flow key, next, *prev;
	struct nxray_bpf *obj;
	struct nx_listener l;
	struct nx_conn c;
	struct stat st;

	while ((opt = getopt(argc, argv, "t:p:N:mEh")) != -1) {
		switch (opt) {
		case 't': secs = atoi(optarg); break;
		case 'p': port = atoi(optarg); break;
		case 'N': netns = optarg; break;
		case 'm': machine = 1; break;
		case 'E': every = 1; break;
		default: usage(argv[0]);
		}
	}
	if (geteuid()) {
		fprintf(stderr, "nxray must run as root: use sudo\n");
		return 1;
	}
	if (stat(netns, &st)) {
		fprintf(stderr, "cannot open %s: %s\n", netns, strerror(errno));
		return 1;
	}

	libbpf_set_print(quiet_libbpf);
	obj = nxray_bpf__open();
	if (!obj) {
		fprintf(stderr, "cannot open the eBPF programs\n");
		return 1;
	}
	obj->rodata->target_netns = st.st_ino;
	obj->rodata->target_port = port;
	obj->rodata->send_events = every;
	err = nxray_bpf__load(obj);		/* the verifier checks everything here */
	if (!err)
		err = nxray_bpf__attach(obj);
	if (!err && every && !(rb = ring_buffer__new(bpf_map__fd(obj->maps.events), on_event, &n_events, NULL)))
		err = -errno;
	if (err) {
		fprintf(stderr, "cannot load the eBPF programs: %s\n", strerror(-err));
		nxray_bpf__destroy(obj);
		return 1;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, secs ? "Watching for %d seconds...\n" : "Watching. Press Ctrl+C for the report.\n", secs);
	for (__u64 end = now_ns() + secs * 1000000000ULL; !stop && (!secs || now_ns() < end);)
		if (rb)
			ring_buffer__poll(rb, 100);
		else
			usleep(100000);
	nxray_bpf__detach(obj);
	if (rb) {
		ring_buffer__consume(rb);
		fprintf(stderr, "events received %llu, lost %llu\n", n_events, (unsigned long long)obj->bss->events_lost);
		ring_buffer__free(rb);
	}

	for (prev = NULL; !bpf_map_get_next_key(bpf_map__fd(obj->maps.listeners), prev, &next); prev = &key) {
		key = next;
		if (!bpf_map_lookup_elem(bpf_map__fd(obj->maps.listeners), &key, &l)) {
			show_listener(&key, &l, machine);
			shown += l.full > 0;
		}
	}
	for (prev = NULL; !bpf_map_get_next_key(bpf_map__fd(obj->maps.conns), prev, &next); prev = &key) {
		key = next;
		if (!bpf_map_lookup_elem(bpf_map__fd(obj->maps.conns), &key, &c)) {
			show_conn(&key, &c, machine);
			shown++;
		}
	}
	if (!shown && !machine)
		printf("\nNo TCP connections seen.\n");
	nxray_bpf__destroy(obj);
	return 0;
}
