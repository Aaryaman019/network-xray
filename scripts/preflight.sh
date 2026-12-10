#!/usr/bin/env bash
# Check that this machine can run Network X-ray. Paste the output when reporting a problem.
set -u
ok()   { printf '  [ok]   %s\n' "$1"; }
bad()  { printf '  [FAIL] %s\n' "$1"; FAIL=1; }
warn() { printf '  [warn] %s\n' "$1"; }
FAIL=0

echo "kernel: $(uname -r)   distro: $(. /etc/os-release; echo "$PRETTY_NAME")"
[[ $EUID -eq 0 ]] && ok "running as root" || bad "run with sudo (loading BPF needs CAP_BPF/CAP_SYS_ADMIN)"

major=$(uname -r | cut -d. -f1); minor=$(uname -r | cut -d. -f2)
if (( major > 5 || (major == 5 && minor >= 17) )); then ok "kernel >= 5.17 (kfree_skb has drop reasons)"; else bad "kernel < 5.17: kfree_skb has no reason field"; fi

TR=/sys/kernel/tracing
[[ -d $TR/events ]] || TR=/sys/kernel/debug/tracing
[[ -d $TR/events ]] && ok "tracefs at $TR" || bad "tracefs not mounted: sudo mount -t tracefs nodev /sys/kernel/tracing"
for tp in tcp/tcp_probe tcp/tcp_retransmit_skb sock/inet_sock_set_state tcp/tcp_send_reset tcp/tcp_receive_reset skb/kfree_skb; do
    [[ -f $TR/events/$tp/format ]] && ok "tracepoint $tp" || bad "tracepoint $tp missing"
done
grep -q "field:enum skb_drop_reason reason\|reason;" $TR/events/skb/kfree_skb/format 2>/dev/null && ok "kfree_skb has reason" || bad "kfree_skb has no reason field"

[[ -d /lib/modules/$(uname -r)/build ]] && ok "kernel headers in /lib/modules/$(uname -r)/build" \
    || bad "no kernel headers: sudo apt install linux-headers-$(uname -r)"
python3 -c "import bcc" 2>/dev/null && ok "python3 can import bcc" || bad "python3 cannot import bcc: sudo apt install python3-bpfcc"
python3 -c "import rich" 2>/dev/null && ok "python3 can import rich" || bad "sudo apt install python3-rich"
for c in tc nft ip; do command -v $c >/dev/null && ok "$c found" || bad "$c missing: sudo apt install iproute2 nftables"; done
if modprobe sch_netem 2>/dev/null; then ok "sch_netem available"; else
    warn "sch_netem missing: fault scripts fall back to tbf/nft (on Ubuntu: sudo apt install linux-modules-extra-$(uname -r))"; fi
exit $FAIL
