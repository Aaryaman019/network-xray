#!/usr/bin/env bash
# Rule 4: loss somewhere on the network path, not on this host.
# The drop happens inside the router namespace, which this host's probes do
# not see (different network namespace = different machine). All we observe
# is retransmits with no local drop reason and no local qdisc drops.
source "$(dirname "$0")/lab.sh"
lab_up; clear_faults
banner "path loss" "Packet loss on the network path (not on this host)"
if has_netem; then
    ip netns exec xr-router tc qdisc replace dev xr-r1 root netem loss 3%
else
    echo "(sch_netem not available: dropping 3% at random with nftables inside the router)"
    ip netns exec xr-router nft add table inet netxray_lab
    ip netns exec xr-router nft add chain inet netxray_lab lossy '{ type filter hook forward priority 0; }'
    ip netns exec xr-router nft add rule inet netxray_lab lossy ip daddr $PEER_IP numgen random mod 100 '<' 3 drop
fi
start_peer_server
run_client --seconds 15
clear_faults
