#include "diagnose.h"

const char *cause_name[] = {
	[FIREWALL] = "Dropped by this machine's firewall", [LOSS] = "Packet loss on the network path",
	[SLOW_READER] = "Receiver too slow", [BUFFERBLOAT] = "Bufferbloat",
	[SLOW_APP] = "Slow server application", [ACCEPT_FULL] = "Accept queue full",
	[HEALTHY] = "Healthy", [UNKNOWN] = "Unknown (not enough data)",
};
const char *cause_id[] = {
	[FIREWALL] = "firewall", [LOSS] = "packet loss", [SLOW_READER] = "slow reader",
	[BUFFERBLOAT] = "bufferbloat", [SLOW_APP] = "slow app", [ACCEPT_FULL] = "accept full",
	[HEALTHY] = "healthy", [UNKNOWN] = "unknown",
};

struct metrics measure(const struct nx_conn *c, __u64 now_ns)
{
	struct metrics m = {0};
	__u64 end = c->closed ? c->last_ns : now_ns;
	__u64 zwin = c->zwin_ns;

	if (end > c->start_ns)
		m.secs = (end - c->start_ns) / 1e9;
	if (c->zwin_since_ns && end > c->zwin_since_ns)
		zwin += end - c->zwin_since_ns;		/* still stuck right now */
	if (m.secs > 0)
		m.zwin_pct = 100.0 * zwin / 1e9 / m.secs;
	if (c->rtt_samples)
		m.rtt_avg_ms = (double)c->rtt_sum_us / c->rtt_samples / 1000;
	m.rtt_min_ms = c->rtt_min_us / 1000.0;
	m.rtt_max_ms = c->rtt_max_us / 1000.0;
	m.lost = c->retransmits > c->needless ? c->retransmits - c->needless : 0;
	if (c->segs_out)
		m.lost_pct = 100.0 * m.lost / c->segs_out;
	if (c->app_replies)
		m.app_avg_ms = (double)c->app_sum_us / c->app_replies / 1000;
	m.app_max_ms = c->app_max_us / 1000.0;
	return m;
}

enum cause diagnose(const struct nx_conn *c, const struct metrics *m, int found[N_CAUSES])
{
	found[FIREWALL] = c->fw_drops > 0;
	/* Resends that our own firewall caused are not the network's fault */
	found[LOSS] = !c->fw_drops && m->lost >= LOSS_MIN_SEGS && m->lost_pct >= LOSS_MIN_PERCENT;
	found[SLOW_READER] = m->zwin_pct >= ZWIN_MIN_PERCENT;
	found[BUFFERBLOAT] = m->rtt_avg_ms >= BLOAT_RATIO * m->rtt_min_ms &&
			     m->rtt_avg_ms - m->rtt_min_ms >= BLOAT_MIN_EXTRA_MS;
	found[SLOW_APP] = c->is_server && m->app_avg_ms >= APP_MIN_MS;

	for (int i = 0; i < N_CAUSES; i++)	/* the enum order is the priority order */
		if (found[i])
			return i;
	return c->rtt_samples >= MIN_RTT_SAMPLES ? HEALTHY : UNKNOWN;
}
