#!/bin/sh
# Phase 23: the l4lb front sees by itself that its IPIP does not arrive at a node.
# (l4lb/pathprobe, with the balancer's XDP program on the same interface.)
#
# Checks:
#   - with everything set up, stats of the l4lb says the popcache node is reachable;
#   - with rp_filter strict on the node, and so on its tunnel, it says unreachable, while
#     the node is still connected to the control plane;
#   - with rp_filter off again, it is back;
#   - /metrics says the same (through metricsgw);
#   - the answers have a counter of their own and are not in the packets per source, while
#     another packet from the VIP is.
# That the other pairs are untouched is TestBrokenDecapIsSeenPerPair (l4lb/pathprobe).
#
# Builds on phase3_dummy.sh. SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
L4LB=node1.l4lb.dp.system.kscale.local
VIP=192.0.2.10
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

# sum METRIC PATTERN: the sum of the metric's series that match.
metrics() { ex metricsgw "wget -qO- http://127.0.0.1:9091/metrics"; }
sum() { metrics | grep "^$1{" | grep -F "$2" | awk '{n+=$NF} END {print n+0}'; }

sh ./phase3_dummy.sh >/dev/null

await reachable "set up"
metric 1
i=0
until [ "$(sum ksdk_l4lb_ebpf_path_probe_reply_total '')" -ge 5 ]; do
	i=$((i+1))
	[ $i -gt 15 ] && { echo "FAIL: the answers are not counted" >&2; metrics | grep -E 'path_probe|src_ip_map' >&2; exit 1; }
	sleep 2
done
echo "PASS: the answers are counted"
[ "$(sum ksdk_l4lb_ebpf_src_ip_map '')" -gt 0 ] || { echo "FAIL: no packets per source at all" >&2; exit 1; }
n=$(sum ksdk_l4lb_ebpf_src_ip_map "src_ip=\"$VIP\"")
[ "$n" = 0 ] || { echo "FAIL: $n packets per source from the VIP" >&2; metrics | grep src_ip_map >&2; exit 1; }
echo "PASS: the answers are not in the packets per source"
ex popcache "ping -c 3 -W 1 -I $VIP 10.5.0.3" >/dev/null 2>&1 || true # answered or not, they arrive
i=0
until [ "$(sum ksdk_l4lb_ebpf_src_ip_map "src_ip=\"$VIP\"")" = 3 ]; do
	i=$((i+1))
	[ $i -gt 15 ] && { echo "FAIL: 3 other packets from the VIP are not in the packets per source" >&2; metrics | grep src_ip_map >&2; exit 1; }
	sleep 2
done
echo "PASS: other packets from the VIP are in the packets per source"
# On "all", of which and the tunnel's the larger counts: netagent sets the tunnel's own back
# to 0 within 10 s.
ALL=$(ex popcache "cat /proc/sys/net/ipv4/conf/all/rp_filter" | tr -d '\r')
ex popcache "sysctl -wq net.ipv4.conf.all.rp_filter=1"
await unreachable "rp_filter strict on the node"
metric 0
cli --resource node --op list | grep -q popcache && echo "PASS: the node is still connected" || { echo "FAIL: the popcache node is gone" >&2; exit 1; }
ex popcache "sysctl -wq net.ipv4.conf.all.rp_filter=$ALL"
await reachable "rp_filter as before"
