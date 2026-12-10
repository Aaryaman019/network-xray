#!/usr/bin/env bash
# Print struct offsets of the RUNNING kernel (read from BTF with pahole) as
# -D flags for the BPF program. Only needed when the kernel headers that BCC
# compiles against do not match the running kernel exactly, e.g.:
#   export NETXRAY_CFLAGS="$(scripts/btf_offsets.sh)"
#   sudo -E python3 -m netxray
# Requires: apt install dwarves
set -euo pipefail
off() { pahole -C "$1" 2>/dev/null | awk -v f="$2" '$0 ~ "[ *]"f";" { for (i=1;i<=NF;i++) if ($i=="/*") { print $(i+1); exit } }'; }
net_ns=$(off net ns); ns_inum=$(off ns_common inum)
echo "-DOFF_SKB_HEAD=$(off sk_buff head) -DOFF_SKB_NH=$(off sk_buff network_header)" \
     "-DOFF_SKB_DEV=$(off sk_buff dev) -DOFF_SKB_SK=$(off sk_buff sk)" \
     "-DOFF_DEV_NET=$(off net_device nd_net) -DOFF_SK_NET=$(off sock_common skc_net)" \
     "-DOFF_NET_INUM=$((net_ns + ns_inum))"
