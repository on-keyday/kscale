#!/bin/sh
# Phase 15: the l4lb port filter (B7). With vip port_filter on, the l4lb's XDP
# forwards VIP-destined TCP/UDP only on the ports the router ACL declarations
# (open_port, net_service) open and on routed ports; anything else is dropped in
# XDP (a client times out instead of reaching a node) and counted
# (ksdk_l4lb_ebpf_port_filter_drop_total).
#
# Checks (setup: phase3_dummy — fresh CP, real XDP, popcache behind the VIP):
#   - filter off: VIP:8081 (no listener on popcache) is refused (curl exit 7):
#     the l4lb forwards an undeclared port to the node;
#   - open_port tcp:80 + vip port_filter on: VIP:80 still answers (popcache's
#     status, whatever it is; 000 = nothing answered), VIP:8081
#     times out (exit 28) and the drop counter is >= 1;
#   - tcp:8081 added to open_port: refused again (reaches the node); removed:
#     times out again;
#   - port_filter off: VIP:8081 refused again;
#   - with OLD_LB_O set (an lb.o built before the filter, on the host): that
#     object loaded through l4lb_object with port_filter on — vip apply reports
#     that the l4lb cannot filter, and VIP:8081 is forwarded (refused, exit 7).
# SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
L4LB=node1.l4lb.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 30 l4lb cp >&2; exit 1; }
# curl exit codes: 0 = answered, 7 = refused (an RST came back), 28 = timeout.
probe() { ex client "curl -s -m 3 -o /dev/null http://$VIP:$1/; echo \"exit=\$?\"" | tr -d '\r' || true; }
http80() { ex client "curl -s -m 3 -o /dev/null -w '%{http_code}' http://$VIP/" || true; }
# expect PORT EXIT WHAT: retry for a few seconds (pushes are asynchronous).
expect() {
	i=0
	while :; do
		got=$(probe "$1")
		[ "$got" = "exit=$2" ] && { echo "PASS: VIP:$1 $got ($3)"; return 0; }
		i=$((i+1)); [ $i -gt 5 ] && fail "VIP:$1: $got, want exit=$2 ($3)"
		sleep 1
	done
}
drops() {
	cli --resource stats --op scrape-metrics --common_name "$L4LB" |
		python3 -c "import json,re,sys; t=sys.stdin.read(); m=json.loads(t[re.search(r'^[{]', t, re.M).start():])['metrics']; v=[l.split()[-1] for l in m.splitlines() if l.startswith('ksdk_l4lb_ebpf_port_filter_drop_total')]; print(int(float(v[0])) if v else -1)"
}

sh ./phase3_dummy.sh >/dev/null

echo "=== filter off: an undeclared port reaches the node ==="
# popcache answers VIP:80 (with whatever status: no origin is configured here);
# 000 means nothing answered.
c=$(http80); [ -n "$c" ] && [ "$c" != "000" ] || fail "VIP:80 before the filter: HTTP '$c'"
expect 8081 7 "forwarded to popcache, nothing listens"

echo "=== open_port tcp:80, vip port_filter on ==="
must --resource open-port --op apply --acl_name e2e --ports '["tcp:80","udp:443"]'
must --resource vip --op apply --vip $VIP --port_filter true
expect 8081 28 "dropped by the l4lb"
c=$(http80); [ -n "$c" ] && [ "$c" != "000" ] || fail "VIP:80 with the filter on: HTTP '$c'"
echo "PASS: VIP:80 HTTP $c (declared)"
i=0
until [ "$(drops)" -ge 1 ]; do
	i=$((i+1)); [ $i -gt 10 ] && fail "port_filter_drop_total stayed $(drops)"
	sleep 1
done
echo "PASS: port_filter_drop_total = $(drops)"

echo "=== declare tcp:8081, then take it back ==="
must --resource open-port --op apply --acl_name e2e --ports '["tcp:80","udp:443","tcp:8081"]'
expect 8081 7 "declared: forwarded again"
must --resource open-port --op apply --acl_name e2e --ports '["tcp:80","udp:443"]'
expect 8081 28 "undeclared again: dropped"

echo "=== port_filter off ==="
must --resource vip --op apply --vip $VIP
expect 8081 7 "filter off: forwarded"

if [ -n "$OLD_LB_O" ]; then
	echo "=== an lb.o that predates the filter (new agent): every port forwarded ==="
	$DC cp "$OLD_LB_O" cp:/data/lb-old.o
	ex cp "cp /objs/init_crypto.o /data/init_crypto-e2e.o"
	for f in lb-old.o init_crypto-e2e.o; do
		must --resource cplane-file --op upload --file-name "$f" --content "/data/$f"
		must --resource node-file --op apply --name "l4lb-$f" --node "$L4LB" --cplane-file "$f" --save-as "$f"
		i=0
		until ex l4lb "test -s /data/l4lb_files/$f"; do
			i=$((i+1)); [ $i -gt 30 ] && fail "$f never reached the l4lb file store"
			sleep 1
		done
	done
	must --resource l4lb-object --op apply --node "$L4LB" --object lb-old.o --crypto-object init_crypto-e2e.o --pin-dir /sys/fs/bpf
	out=$(cli --resource vip --op apply --vip $VIP --port_filter true)
	echo "$out" | grep -q 'no port filter' || fail "vip apply with the old object did not report it: $out"
	echo "PASS: vip apply reports the old object: $(echo "$out" | grep -o 'no port filter[^"]*' | head -1)"
	expect 8081 7 "old object ignores the filter: forwarded"
	c=$(http80); [ -n "$c" ] && [ "$c" != "000" ] || fail "VIP:80 with the old object: HTTP '$c'"
	echo "PASS: VIP:80 HTTP $c with the old object"
else
	echo "SKIP: old lb.o check (set OLD_LB_O to an lb.o built before the port filter)"
fi
echo "=== phase 15 PASS ==="
