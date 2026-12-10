#!/usr/bin/env bash
# Run every fault in order. Start `sudo python3 -m netxray` in another terminal first.
set -e
cd "$(dirname "$0")"
for f in 0*.sh; do bash "$f"; sleep 12; done
bash lab.sh down
