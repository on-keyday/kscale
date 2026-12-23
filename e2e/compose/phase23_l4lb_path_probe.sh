#!/bin/sh
# Phase 23: the l4lb front sees by itself that its IPIP does not arrive at a node.
# (l4lb/pathprobe, with the balancer's XDP program on the same interface.)
#
# Checks:
#   - with everything set up, stats of the l4lb says the popcache node is reachable;
#   - with rp_filter strict on the node's tunnel, it says unreachable, while the node
#     is still connected to the control plane;
#   - with rp_filter off again, it is back;
#   - /metrics says the same (through metricsgw).
# That the other pairs are untouched is TestBrokenDecapIsSeenPerPair (l4lb/pathprobe).
#
# Builds on phase3_dummy.sh. SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
L4LB=node1.l4lb.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
ex() { $DC exec -T "$1" sh -c "$2"; }
stats() { cli --resource stats --op get --common_name $L4LB; }
# await STATE NAME: until the stats have a destination in this state.
await() {
	i=0
	until stats | grep -qE "\"?[sS]tate\"?: *\"?$1\"?"; do
		i=$((i+1))
		[ $i -gt 10 ] && { echo "FAIL: $2: not $1" >&2; stats | grep -iE -A12 'path_?probe' >&2; exit 1; }
		sleep 2
	done
	echo "PASS: $2: $1"
}

# metric VALUE: until /metrics has ksdk_l4lb_path_probe_reachable VALUE.
metric() {
	i=0
	until ex metricsgw "wget -qO- http://127.0.0.1:9091/metrics" | grep -qE "^ksdk_l4lb_path_probe_reachable\{.*\} $1\$"; do
		i=$((i+1))
		[ $i -gt 15 ] && { echo "FAIL: ksdk_l4lb_path_probe_reachable is not $1" >&2; ex metricsgw "wget -qO- http://127.0.0.1:9091/metrics" | grep path_probe >&2; exit 1; }
		sleep 2
	done
	echo "PASS: ksdk_l4lb_path_probe_reachable $1"
}

sh ./phase3_dummy.sh >/dev/null

await reachable "set up"
metric 1
TUN=$(ex popcache "ip -o link show type ipip" | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -v tunl0 | head -1 | tr -d '\r')
[ -n "$TUN" ] || { echo "FAIL: no tunnel on the node" >&2; exit 1; }
ex popcache "sysctl -wq net.ipv4.conf.$TUN.rp_filter=1"
await unreachable "rp_filter strict on the node's tunnel"
metric 0
cli --resource node --op list | grep -q popcache && echo "PASS: the node is still connected" || { echo "FAIL: the popcache node is gone" >&2; exit 1; }
ex popcache "sysctl -wq net.ipv4.conf.$TUN.rp_filter=0"
await reachable "rp_filter off again"
