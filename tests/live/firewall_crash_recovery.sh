#!/bin/bash
# A killed agent leaves its blocks in the kernel; the next run must find and remove them. Real kernel, Linux containers, the Rust binary:
# attacker reachable -> blocked by the agent -> agent killed with SIGKILL -> STILL blocked (the problem) -> `firewall reconcile` -> reachable again.
# Needs Docker, the cloudboot-ai-aggregator image (for nft) and: cd agent-rs && cargo build --release --target x86_64-unknown-linux-musl
set -u
cd "$(dirname "$0")/../.."
BIN="$(pwd)/agent-rs/target/x86_64-unknown-linux-musl/release/cloudily-agent"
command -v cygpath >/dev/null && BIN="$(cygpath -w "$BIN")"
IMG=cloudboot-ai-aggregator:latest
export MSYS_NO_PATHCONV=1
docker rm -f fw-victim fw-attacker >/dev/null 2>&1; docker network rm fwnet2 >/dev/null 2>&1
docker network create --subnet 10.78.0.0/24 fwnet2 >/dev/null
docker run -d --name fw-victim --network fwnet2 --ip 10.78.0.10 --cap-add NET_ADMIN -v "$BIN:/cloudily-agent" --entrypoint python $IMG -m http.server 8080 >/dev/null
docker run -d --name fw-attacker --network fwnet2 --ip 10.78.0.20 alpine sleep 600 >/dev/null
sleep 3
probe(){ docker exec fw-attacker wget -q -T 3 -O /dev/null http://10.78.0.10:8080/ && echo REACHABLE || echo BLOCKED; }
fail=0
expect(){ got=$(probe); echo "$1: $got"; [ "$got" = "$2" ] || fail=1; }
expect "1. before any block                " REACHABLE
docker exec -d fw-victim sh -c '/cloudily-agent firewall hold 10.78.0.20 300 > /tmp/hold.log 2>&1'
sleep 3
expect "2. agent running, attacker blocked " BLOCKED
KILL='import os, glob
n = 0
for p in glob.glob("/proc/[0-9]*/cmdline"):
    if b"firewall" in open(p, "rb").read() and b"hold" in open(p, "rb").read() and int(p.split("/")[2]) != os.getpid():
        os.kill(int(p.split("/")[2]), 9); n += 1
print(n)'
echo "   killed $(docker exec fw-victim python -c "$(printf "$KILL")") agent process(es) with SIGKILL"
sleep 1
alive=$(docker exec fw-victim python -c 'import glob, os; print(sum(1 for p in glob.glob("/proc/[0-9]*/cmdline") if b"cloudily-agent" in open(p, "rb").read() and int(p.split("/")[2]) != os.getpid()))')
echo "   agent processes still alive: $alive"; [ "$alive" = "0" ] || fail=1
echo "   (agent killed with SIGKILL; kernel set now: $(docker exec fw-victim sh -c 'nft list set ip cloudily blocklist 2>&1 | grep -o "10\.78\.0\.[0-9]*" | tr "\n" " "'))"
expect "3. agent dead, block left behind   " BLOCKED
docker exec fw-victim /cloudily-agent firewall reconcile | sed 's/^/   agent: /'
expect "4. after reconcile                 " REACHABLE
docker rm -f fw-victim fw-attacker >/dev/null; docker network rm fwnet2 >/dev/null
[ $fail = 0 ] && echo "CRASH RECOVERY TEST PASSED" || echo "CRASH RECOVERY TEST FAILED"
exit $fail
