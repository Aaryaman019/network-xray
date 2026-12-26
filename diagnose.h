/* The rules that turn measurements into a diagnosis. */
#ifndef DIAGNOSE_H
#define DIAGNOSE_H
#include <linux/types.h>
#include "nxray.h"

/* In priority order: causes we measure directly come before loss, which TCP can only infer */
enum cause { FIREWALL, SLOW_READER, SLOW_APP, BUFFERBLOAT, LOSS, N_CAUSES, ACCEPT_FULL = N_CAUSES, HEALTHY, UNKNOWN };

/* Thresholds: set from 70 tuning runs, then scored on 210 separate ones */
#define LOSS_MIN_SEGS		3	/* ignore one or two stray resends */
#define LOSS_MIN_PERCENT	0.5
#define BLOAT_RATIO		2.0	/* average delay this many times its minimum */
#define BLOAT_MIN_EXTRA_MS	30.0
#define ZWIN_MIN_PERCENT	20.0	/* share of the time with no room to send */
#define APP_MIN_MS		100.0
#define MIN_RTT_SAMPLES		5	/* fewer than this: not enough data */

struct metrics {
	__u32 lost;		/* resends that were really needed */
	double secs, rtt_avg_ms, rtt_min_ms, rtt_max_ms, lost_pct, app_avg_ms, app_max_ms, zwin_pct;
};

struct metrics measure(const struct nx_conn *c, __u64 now_ns);
/* Fills found[] with every rule that matched; returns the main cause. */
enum cause diagnose(const struct nx_conn *c, const struct metrics *m, int found[N_CAUSES]);
extern const char *cause_name[];	/* for people */
extern const char *cause_id[];		/* for scripts */

#endif
