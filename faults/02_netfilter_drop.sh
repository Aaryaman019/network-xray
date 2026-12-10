#!/usr/bin/env bash
# Rule 2: a firewall rule drops the traffic.
# Kernel view: nf_hook_slow() runs the nftables chain on the input hook, the
# rule verdict is DROP, and the skb is freed with reason NETFILTER_DROP.
source "$(dirname "$0")/lab.sh"
lab_up; clear_faults
banner "netfilter drop" "Dropped by the local firewall (netfilter)"
pkill -f "traffic.py server --bind $HOST_IP" 2>/dev/null || true
"$PY" "$HERE/traffic.py" server --bind $HOST_IP --port 9997 >/dev/null 2>&1 &
SRV=$!
nft add table inet netxray_lab
nft add chain inet netxray_lab input '{ type filter hook input priority 0; }'
nft add rule inet netxray_lab input tcp dport 9997 counter drop
# The peer keeps retrying its SYN (1s, 2s, 4s ...) and every copy is dropped.
ip netns exec xr-peer "$PY" -c "import socket; socket.create_connection(('$HOST_IP', 9997), 8)" 2>&1 | tail -1 || true
nft list table inet netxray_lab | grep counter
nft delete table inet netxray_lab
kill $SRV
