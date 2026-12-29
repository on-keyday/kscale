#!/bin/sh
# Phase 30: new requests through the VIP are answered while the popcache agent of one of
# two nodes is replaced.
#
# An agent that is told to stop (SIGTERM) reports that it is leaving and serves on for
# --leave-wait, in which the control plane takes its node out of the l4lb's destinations
# (popcache/control Leave, reconcile/peering_support.go).
#
# Checks (setup: phase3_dummy, with docker-compose.popcache-restart.yml):
#   - with two popcache nodes, a restart of node1's agent fails no request;
#   - it was taken out of the destinations, and is one again afterwards;
#   - the same restart with --leave-wait 0 does fail some: else the first check would
#     show nothing.
# SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
export COMPOSE_FILE=docker-compose.yml:docker-compose.popcache-restart.yml
DC="docker compose -p kscale"
VIP=192.0.2.10
POP2=node2.popcache.dp.system.kscale.local
NET2=node2.net.dp.system.kscale.local
ex() { $DC exec -T "$1" sh -c "$2"; }
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
die() { echo "FAIL: $*" >&2; $DC --profile popcache2 logs --tail 30 popcache popcache2 net2 cp >&2; exit 1; }
fail=0
check() { # check NAME COMMAND...
	name=$1; shift
	if "$@"; then echo "PASS: $name"; else echo "FAIL: $name"; fail=1; fi
}
# The size of the last set of destinations that the control plane pushed to the l4lb: its
# own entry and one per popcache node.
dests() { pushes | tail -1; }
pushes() { $DC logs --no-log-prefix cp 2>&1 | grep 'peering: pushed' | grep 'l4lb' | grep -oE 'count=[0-9]+' | cut -d= -f2; }
wait_dests() {
	i=0
	until [ "$(dests)" = "$1" ]; do
		i=$((i+1)); [ $i -gt 40 ] && die "the l4lb has $(dests) destinations, want $1 ($2)"
		sleep 1
	done
}
# restart_under_load SECONDS: SIGTERM to node1's agent 3 s into that many seconds of
# requests, each on a new connection. Sets total and bad.
restart_under_load() {
	$DC exec -T client sh -c "end=\$((\$(date +%s)+$1)); while [ \$(date +%s) -lt \$end ]; do curl -s -m 3 -o /dev/null -w '%{http_code}\n' http://$VIP/ || echo FAIL; sleep 0.05; done > /tmp/curlpoll 2>&1" &
	load=$!
	sleep 3
	old=$(ex popcache "pidof popcacheagent" | tr -d '\r')
	ex popcache "kill -TERM $old"
	wait $load
	[ "$(ex popcache "pidof popcacheagent" | tr -d '\r')" != "$old" ] || die "the agent did not restart"
	total=$(ex client "wc -l < /tmp/curlpoll" | tr -d '\r ')
	bad=$(ex client "grep -vc '^502' /tmp/curlpoll || true" | tr -d '\r ') # popcache has no origin: 502
}

sh ./phase3_dummy.sh >/dev/null

echo "=== a second popcache node ==="
ex popcache "mkdir -p /data/node2"
for app in popcache net; do
	must --resource authority --op apply --authority_name node2.$app.dp.system
	tok=$(cli --resource bootstrap-token --op issue --duration 5m --appName $app --domain $app.dp.system.kscale.local --expires_period 1h |
		python3 -c 'import sys,json; t=sys.stdin.read(); o, end = json.JSONDecoder().raw_decode(t, t.index("{")); print(o["token"]); sys.stderr.write(t[end:].lstrip())') # what docker or the cli says may follow
	[ -n "$tok" ] || die "no token for node2's $app"
	ex popcache "echo $tok | base64 -d > /data/node2/bootstrap.$app.token"
done
$DC --profile popcache2 up -d popcache2 net2
i=0
until n=$(cli --resource node --op list) && echo "$n" | grep -q "\"$POP2\"" && echo "$n" | grep -q "\"$NET2\""; do
	i=$((i+1)); [ $i -gt 20 ] && die "node2 never joined"
	sleep 3
done
must --resource interface --op apply --node $POP2 --interface eth0
must --resource interface --op apply --node $NET2 --interface eth0
i=0
until ex popcache2 "ip -4 addr show dev lo | grep -q $VIP && ip -o link show type ipip | grep -qv tunl0"; do
	i=$((i+1)); [ $i -gt 30 ] && die "node2 has no VIP or no tunnel"
	sleep 1
done
ex popcache2 "sysctl -wq net.ipv4.conf.all.rp_filter=0"
# As in phase3_dummy: XDP_TX to a veth needs a program on its peer.
IDX=$(ex popcache2 "cat /sys/class/net/eth0/iflink" | tr -d '\r')
docker run --rm --privileged --network host kscale-e2e sh -c "
	veth=\$(ip -o link | awk -F': ' '/^${IDX}: /{print \$2}' | cut -d'@' -f1)
	ip link set dev \$veth xdpdrv obj /objs/dummy.o sec xdp"
must --resource node --op start --common_name $POP2
wait_dests 3 "both popcache nodes run"
sleep 2

n0=$(pushes | wc -l)
restart_under_load 30 # until node1 is back among the destinations
seq=$(pushes | tail -n +$((n0+1)) | tr '\n' ' ')
check "no request failed over the restart ($bad of $total)" [ "${total:-0}" -gt 100 -a "$bad" = 0 ]
check "under that load node1 left the destinations and came back (sizes: $seq)" [ "$seq" = "2 3 " ]

ex popcache "echo --leave-wait=0 > /flags; kill -TERM \$(pidof popcacheagent)" # the next process has the flag
sleep 25
wait_dests 3 "before the restart without --leave-wait"
restart_under_load 15
check "without --leave-wait the restart fails some ($bad of $total)" [ "${bad:-0}" -gt 0 ]
exit $fail
