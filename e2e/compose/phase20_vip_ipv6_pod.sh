#!/bin/sh
# Phase 20: the IPv6 VIP reaches a pod-network container. client -> [VIP6]:8080
# -> l4lb XDP (IPv6 in IPv4, protocol 41) -> netdp on the node's eth0 (decap, DNAT
# to the pod's IPv6 address) -> pod -> SNAT to the VIP, straight to the client.
#
# Checks:
#   - the pod has its IPv6 address;
#   - VIP6:8080 answers 3/3 from the pod, and the IPv4 VIP still does 3/3;
#   - VIP6:8081, which no pod owns, is not steered (netdp's counters);
#   - netdp's TestVIP6RealPod, which phase 6 runs in the node, passed and was not
#     skipped: the transport (TCP and UDP, 1 MiB, the client's address).
#
# Builds on phase 6, which it runs first: its container "web" and its datapath
# object are still there. The compose network has no IPv6: the script gives the
# containers addresses. SYSTEM docker only.
set -e
cd "$(dirname "$0")"
sh ./phase6_workload_pod.sh

export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
VIP6=2001:db8::10
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
ex() { $DC exec -T "$1" sh -c "$2"; }
get3() { # $1 host -> number of 3 tries that returned workload-ok
	n=0
	for i in 1 2 3; do
		body=$(ex client "curl -g -s -m 3 'http://$1:8080/'" || true)
		echo "  $1 try $i: ${body:-<no response>}" >&2
		[ "$body" = "workload-ok" ] && n=$((n+1))
	done
	echo $n
}
counter() { # sum a netdp counter across CPUs (index per the C enum)
	ex workloadnode "bpftool -j map dump name netdp_counters" |
		python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(v['value'] for e in d if e['formatted']['key']==$1 for v in e['formatted']['values']))"
}

n=3
for c in l4lb popcache client; do
	ex $c "sysctl -wq net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.eth0.disable_ipv6=0 net.ipv6.conf.lo.disable_ipv6=0; ip -6 addr add 2001:db8:5::$n/64 dev eth0 nodad"
	n=$((n+1))
done
ex client "ip -6 route replace $VIP6/128 via 2001:db8:5::3 dev eth0"

echo "=== apply the IPv6 VIP ==="
out=$(cli --resource vip --op apply --vip $VIP6)
echo "$out"
echo "$out" | grep -q '^ALLOWED' || { echo "FAIL: vip apply" >&2; exit 1; }
sleep 3

addrs=$(ex workloadnode 'for p in $(pidof httpd); do nsenter -t $p -n ip -6 -o addr show scope global; done' || true)
echo "pod's IPv6 address: ${addrs:-<none>}"
ip_ok=0; echo "$addrs" | grep -q 'fd29:f031:e77e:' && ip_ok=1

ok6=$(get3 "[$VIP6]")
ok4=$(get3 $VIP)
sleep 1 # the last packets of the connections above
steered=$(counter 0); no_port=$(counter 2)
ex client "curl -g -s -m 3 -o /dev/null 'http://[$VIP6]:8081/'" || true
steered2=$(counter 0); no_port2=$(counter 2)
echo "VIP6:8081: in_steered $steered -> $steered2, in_no_port $no_port -> $no_port2"
real_ok=0
ex workloadnode "grep -E '^--- [A-Z]+: TestVIP6RealPod' /tmp/netdp.out" | grep PASS && real_ok=1

echo "=== result (phase 20) ==="
fail=0
[ "$ip_ok" -eq 1 ] && echo "PASS: the pod has its IPv6 address" || { echo "FAIL: the pod has no IPv6 address"; fail=1; }
[ "$ok6" -eq 3 ] && echo "PASS: 3/3 on the IPv6 VIP answered by the pod" || { echo "FAIL: $ok6/3 on the IPv6 VIP"; fail=1; }
[ "$ok4" -eq 3 ] && echo "PASS: 3/3 on the IPv4 VIP" || { echo "FAIL: $ok4/3 on the IPv4 VIP"; fail=1; }
[ "$no_port2" -gt "$no_port" ] && [ "$steered2" -eq "$steered" ] && echo "PASS: a port no pod owns is not steered" || { echo "FAIL: VIP6:8081 was steered, or did not reach the node"; fail=1; }
[ "$real_ok" -eq 1 ] && echo "PASS: TCP and UDP over the IPv6 VIP (TestVIP6RealPod)" || { echo "FAIL: TestVIP6RealPod did not pass"; fail=1; }
exit $fail
