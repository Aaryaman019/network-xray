#!/bin/bash
# Network X-Ray lab: client (10.0.1.2) -- router -- server (10.0.2.2)
# usage: sudo ./lab.sh up | down | test
set -e
down() { for n in client router server; do ip netns del nx-$n 2>/dev/null || true; done; }
up() {
  down
  for n in client router server; do ip netns add nx-$n; ip -n nx-$n link set lo up; done
  ip link add eth0 netns nx-client type veth peer name to-client netns nx-router
  ip link add eth0 netns nx-server type veth peer name to-server netns nx-router
  ip -n nx-client addr add 10.0.1.2/24 dev eth0
  ip -n nx-router addr add 10.0.1.1/24 dev to-client
  ip -n nx-router addr add 10.0.2.1/24 dev to-server
  ip -n nx-server addr add 10.0.2.2/24 dev eth0
  ip -n nx-client link set eth0 up
  ip -n nx-server link set eth0 up
  ip -n nx-router link set to-client up
  ip -n nx-router link set to-server up
  ip -n nx-client route add default via 10.0.1.1
  ip -n nx-server route add default via 10.0.2.1
  ip netns exec nx-router sysctl -qw net.ipv4.ip_forward=1
  echo "lab is up"
}
run_test() {
  echo "--- path from client to server ---"
  ip netns exec nx-client ping -c 3 -i 0.3 10.0.2.2
  echo "--- iperf3, 5 seconds ---"
  ip netns exec nx-server iperf3 -s -1 >/dev/null 2>&1 &
  sleep 1
  ip netns exec nx-client iperf3 -c 10.0.2.2 -t 5
  wait
  echo "LAB OK"
}
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
case "$1" in up) up;; down) down; echo "lab is down";; test) run_test;; *) echo "usage: sudo $0 up|down|test"; exit 1;; esac
