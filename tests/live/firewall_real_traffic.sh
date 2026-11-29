#!/bin/bash
# Real traffic against the Rust firewall module, in Linux containers: an attacker can reach a victim, is blocked, and can reach it again after the unblock.
# Usage (Git Bash on Windows or Linux): tests/live/firewall_real_traffic.sh [nftables iptables]
# Needs Docker, the cloudboot-ai-aggregator image (it has nft + iptables) and a static build:
#   cd agent-rs && cargo build --release --target x86_64-unknown-linux-musl
set -u
cd "$(dirname "$0")/../.."
BIN="$(pwd)/agent-rs/target/x86_64-unknown-linux-musl/release/cloudily-agent"
command -v cygpath >/dev/null && BIN="$(cygpath -w "$BIN")"
IMG=cloudboot-ai-aggregator:latest
export MSYS_NO_PATHCONV=1
docker rm -f fw-victim fw-attacker >/dev/null 2>&1; docker network rm fwnet >/dev/null 2>&1
docker network create --subnet 10.77.0.0/24 fwnet >/dev/null
docker run -d --name fw-victim --network fwnet --ip 10.77.0.10 --cap-add NET_ADMIN -v "$BIN:/cloudily-agent" --entrypoint python $IMG -m http.server 8080 >/dev/null
docker run -d --name fw-attacker --network fwnet --ip 10.77.0.20 alpine sleep 600 >/dev/null
sleep 3
probe(){ docker exec fw-attacker wget -q -T 3 -O /dev/null http://10.77.0.10:8080/ && echo "$1: REACHABLE" || echo "$1: BLOCKED (timeout)"; }
fail=0
expect(){ [ "$(probe "$1" | tee /dev/stderr | grep -c "$2")" = 1 ] || fail=1; }
expect "before block" REACHABLE 2>&1
for BACKEND in "${@:-nftables iptables}"; do for B in $BACKEND; do
  docker exec -d fw-victim sh -c "/cloudily-agent firewall hold 10.77.0.20 12 --backend $B > /tmp/hold.log 2>&1"
  sleep 3
  expect "$B while blocked" BLOCKED 2>&1
  docker exec fw-victim sh -c 'iptables -S INPUT | grep 10.77; nft list ruleset 2>/dev/null | grep -E "10.77|elements"' | sed 's/^/    kernel: /'
  sleep 12
  expect "$B after unblock" REACHABLE 2>&1
  docker exec fw-victim cat /tmp/hold.log | sed 's/^/    agent: /'
  docker exec fw-victim sh -c 'iptables -F INPUT; nft flush ruleset' 2>/dev/null
done; done
docker rm -f fw-victim fw-attacker >/dev/null; docker network rm fwnet >/dev/null
[ $fail = 0 ] && echo "FIREWALL REAL-TRAFFIC TEST PASSED" || echo "FIREWALL REAL-TRAFFIC TEST FAILED"
exit $fail
