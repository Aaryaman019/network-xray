#!/usr/bin/env bash
# Rule 1: nothing listening on the port.
# Kernel view: the SYN reaches tcp_v4_rcv(), the socket lookup finds nothing,
# the kernel replies with RST and frees the SYN with reason NO_SOCKET.
source "$(dirname "$0")/lab.sh"
lab_up; clear_faults
banner "no listener" "Connection refused (client side) and Nothing listening on local port 9998 (server side)"
for i in 1 2 3; do
    # This host as the client: the peer has nothing on 9999 and answers RST.
    "$PY" -c "import socket; socket.create_connection(('$PEER_IP', 9999), 2)" 2>&1 | tail -1 || true
    # This host as the server: the peer connects to our port 9998, nothing listens.
    ip netns exec xr-peer "$PY" -c "import socket; socket.create_connection(('$HOST_IP', 9998), 2)" 2>&1 | tail -1 || true
    sleep 1
done
