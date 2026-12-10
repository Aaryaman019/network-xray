#!/usr/bin/env bash
# Rule 5: bufferbloat. The router's uplink is a 20 Mbit/s bottleneck with a
# huge (400 ms) FIFO in front of it. Nothing is dropped, so TCP keeps growing
# cwnd and the extra packets sit in the queue: RTT rises far above the
# empty-path RTT (min_rtt) while throughput stays flat.
source "$(dirname "$0")/lab.sh"
lab_up; clear_faults
banner "bufferbloat" "Queueing delay (bufferbloat) on the path"
if has_netem; then
    ip netns exec xr-router tc qdisc replace dev xr-r0 root netem delay 10ms   # base RTT
fi
ip netns exec xr-router tc qdisc replace dev xr-r1 root tbf rate 20mbit burst 32kb latency 400ms
start_peer_server
# Cap the send buffer so in-flight data fits the queue: queue grows, nothing drops.
run_client --seconds 15 --sndbuf 262144
clear_faults
