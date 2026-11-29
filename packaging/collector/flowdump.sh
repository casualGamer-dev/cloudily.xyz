#!/bin/sh
# cloudily flow recorder: data collection for model training on a machine that runs the agent in `off` mode.
# Runs `cloudily-agent sniff --dump` in one-hour files (source address, model score and the 45 flow features per flow: no payloads, no destinations),
# compresses finished files, and keeps the whole folder under a size cap by deleting the oldest first.
D="${DUMP_DIR:-/var/lib/cloudily/dumps}"
CAP_MB="${DUMP_CAP_MB:-4000}"
BIN=/usr/local/bin/cloudily-agent
mkdir -p "$D"

# a stop in the middle of an hour leaves one uncompressed file: finish it
for f in "$D"/flows-*.csv; do [ -s "$f" ] && gzip -f "$f"; done 2>/dev/null

while true; do
  f="$D/flows-$(date -u +%Y%m%d-%H%M%S).csv"
  "$BIN" sniff ${CAPTURE_IFACE:+--iface "$CAPTURE_IFACE"} --secs 3600 --dump "$f" >/dev/null 2>&1
  [ -s "$f" ] && gzip -f "$f"
  while [ "$(du -sm "$D" | cut -f1)" -gt "$CAP_MB" ]; do
    old="$(ls -1t "$D"/flows-*.csv.gz 2>/dev/null | tail -1)"
    [ -n "$old" ] || break
    rm -f "$old"
  done
  sleep 1
done
