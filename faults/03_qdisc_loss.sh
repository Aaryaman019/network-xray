#!/usr/bin/env bash
# Rule 3: packets dropped by a queue (qdisc) on THIS host.
# netem randomly drops 5% of packets leaving xr-h. TCP retransmits, and the
# qdisc's drop counter (tc -s qdisc) rises on the interface the flow uses.
source "$(dirname "$0")/lab.sh"
lab_up; clear_faults
banner "qdisc loss" "Packet loss in the local qdisc on xr-h"
if has_netem; then
    tc qdisc replace dev xr-h root netem loss 5%
else
    echo "(sch_netem not available: using a tbf shaper with a tiny queue that tail-drops)"
    tc qdisc replace dev xr-h root tbf rate 50mbit burst 16kb limit 12kb
fi
start_peer_server
run_client --seconds 15
tc -s qdisc show dev xr-h | head -3
clear_faults
