#!/bin/bash
# Installs everything needed on a fresh Ubuntu 24.04 machine or VM.
set -e
sudo apt update
sudo DEBIAN_FRONTEND=noninteractive apt install -y build-essential clang llvm libbpf-dev libelf-dev zlib1g-dev \
  bpftrace iperf3 iproute2 nftables python3 git curl linux-tools-$(uname -r) linux-modules-extra-$(uname -r)
echo "setup finished, now run: make"
