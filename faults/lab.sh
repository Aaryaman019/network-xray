#!/usr/bin/env bash
# Fault lab topology, built from network namespaces on one machine:
#
#   [ this host ]  xr-h 10.77.0.1 ==veth== 10.77.0.2 xr-r0 [ xr-router ] xr-r1 10.77.1.1 ==veth== 10.77.1.2 xr-p [ xr-peer ]
#
# netxray runs on "this host" (the root namespace). The router and peer
# namespaces stand in for other machines: anything that happens inside them
# (drops, queues) is invisible to this host's kernel probes, exactly like a
# real router on the internet. That is what lets us tell "loss on my host"
# apart from "loss on the path".
#
# Usage: sudo faults/lab.sh up | down
# The fault scripts source this file.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"
PEER_IP=10.77.1.2
HOST_IP=10.77.0.1
PORT=5201

lab_up() {
    ip netns add xr-router 2>/dev/null || true
    ip netns add xr-peer 2>/dev/null || true
    if ! ip link show xr-h >/dev/null 2>&1; then
        ip link add xr-h type veth peer name xr-r0 netns xr-router
        ip addr add $HOST_IP/24 dev xr-h
        ip link set xr-h up
        ip -n xr-router addr add 10.77.0.2/24 dev xr-r0
        ip -n xr-router link set xr-r0 up
        ip -n xr-router link set lo up
        ip -n xr-router link add xr-r1 type veth peer name xr-p netns xr-peer
        ip -n xr-router addr add 10.77.1.1/24 dev xr-r1
        ip -n xr-router link set xr-r1 up
        ip -n xr-peer addr add $PEER_IP/24 dev xr-p
        ip -n xr-peer link set xr-p up
        ip -n xr-peer link set lo up
        ip netns exec xr-router sysctl -qw net.ipv4.ip_forward=1
        ip route add 10.77.1.0/24 via 10.77.0.2 dev xr-h
        ip -n xr-peer route add default via 10.77.1.1
        # veth defaults to "noqueue"; give every hop a real queue like a NIC has
        tc qdisc replace dev xr-h root pfifo_fast 2>/dev/null || tc qdisc replace dev xr-h root pfifo
    fi
    echo "lab up: host $HOST_IP <-> router <-> peer $PEER_IP"
}

lab_down() {
    pkill -f "traffic.py server" 2>/dev/null || true
    nft delete table inet netxray_lab 2>/dev/null || true
    ip link del xr-h 2>/dev/null || true
    ip netns del xr-peer 2>/dev/null || true
    ip netns del xr-router 2>/dev/null || true
    echo "lab down"
}

# Reset every qdisc in the lab to a plain FIFO.
clear_faults() {
    tc qdisc replace dev xr-h root pfifo 2>/dev/null || true
    ip netns exec xr-router tc qdisc del dev xr-r0 root 2>/dev/null || true
    ip netns exec xr-router tc qdisc del dev xr-r1 root 2>/dev/null || true
    ip netns exec xr-router nft delete table inet netxray_lab 2>/dev/null || true
    nft delete table inet netxray_lab 2>/dev/null || true
}

has_netem() {
    modprobe sch_netem 2>/dev/null || true
    tc qdisc add dev lo root netem delay 0ms 2>/dev/null || return 1
    tc qdisc del dev lo root
}

start_peer_server() {   # extra args go to traffic.py server
    pkill -f "traffic.py server" 2>/dev/null || true
    ip netns exec xr-peer "$PY" "$HERE/traffic.py" server --port $PORT "$@" >/dev/null 2>&1 &
    sleep 0.5
}

run_client() {          # extra args go to traffic.py client
    "$PY" "$HERE/traffic.py" client --host $PEER_IP --port $PORT "$@"
}

banner() { echo; echo "=== $1"; echo "    expected verdict: $2"; echo; }

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        up) lab_up ;;
        down) lab_down ;;
        *) echo "usage: $0 up|down"; exit 1 ;;
    esac
fi
