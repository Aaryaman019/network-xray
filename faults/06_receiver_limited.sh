#!/usr/bin/env bash
# Rule 6: receiver-limited. The peer's app reads 20 KB/s from a 16 KB socket
# buffer. The buffer fills, the peer advertises a zero window, and our sender
# must stop and send window probes: snd_wnd -> 0 in tcp_probe.
source "$(dirname "$0")/lab.sh"
lab_up; clear_faults
banner "receiver limited" "Receiver-limited: the app on the other end reads too slowly"
start_peer_server --rcvbuf 16384 --read-bps 20000
run_client --seconds 15
pkill -f "traffic.py server" || true
