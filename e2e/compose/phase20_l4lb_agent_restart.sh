#!/bin/sh
# Phase 20: the VIP answers while the l4lb agent is dead and while it starts again.
#
# The balancer's XDP program is attached through a BPF link pinned in the agent's pin
# dir (l4lbdrv.LinkAttacher). Killing the agent leaves it running; the next agent swaps
# its own program into the same link once the control plane has given it its config. The
# control plane keeps the l4lb in the peering meanwhile (reconcile/peering_support.go).
#
# Checks (setup: phase3_dummy, with docker-compose.agent-restart.yml):
#   - the link is pinned, and `ip link` cannot attach another program or take it off;
#   - dpagent is killed (SIGKILL): the program stays; the restarted agent replaces it;
#   - across that, a poll of eth0 never sees it without XDP and a curl loop through the
#     VIP never fails;
#   - the popcache node's tunnel to the l4lb is the same one afterwards;
#   - node stop takes the program, the pin and that tunnel away.
# SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
export COMPOSE_FILE=docker-compose.yml:docker-compose.agent-restart.yml
DC="docker compose -p kscale"
VIP=192.0.2.10
L4LB=node1.l4lb.dp.system.kscale.local
PIN=/sys/fs/bpf/link_xdp_eth0
ex() { $DC exec -T "$1" sh -c "$2"; }
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
built() { $DC logs --no-log-prefix l4lb 2>&1 | grep -c 'l4lb: driver built' || true; }
progid() { ex l4lb "ip -d link show dev eth0" | grep -oE 'prog/xdp id [0-9]+' | awk '{print $3}' | head -1; }
tunnels() { ex popcache "ip -o link show type ipip" | awk -F: '{print $1 $2}' | tr -d '\r'; } # ifindex and name
fail=0
check() { # check NAME COMMAND...
	name=$1; shift
	if "$@"; then echo "PASS: $name"; else echo "FAIL: $name"; fail=1; fi
}

sh ./phase3_dummy.sh >/dev/null

id0=$(progid)
check "XDP attached (prog ${id0:-none})" [ -n "$id0" ]
check "the link is pinned" ex l4lb "test -e $PIN"
refused="grep -qiE \"busy|can't replace\"" # the kernel's reason, not any failure of ip
check "ip link cannot replace the program" ex l4lb "ip link set dev eth0 xdp obj /objs/dummy.o sec xdp 2>&1 | $refused"
check "ip link cannot take the program off" ex l4lb "ip link set dev eth0 xdp off 2>&1 | $refused"
check "the balancer's program is still there" [ "$(progid)" = "$id0" ]

POLL=45
t0=$(date +%s)
$DC exec -d l4lb sh -c "end=\$((\$(date +%s)+$POLL)); while [ \$(date +%s) -lt \$end ]; do ip -d link show dev eth0 | grep -oE -m1 'prog/xdp id [0-9]+' || echo NONE; sleep 0.02; done > /tmp/xdppoll 2>&1"
$DC exec -d client sh -c "end=\$((\$(date +%s)+$POLL)); while [ \$(date +%s) -lt \$end ]; do curl -s -m 2 -o /dev/null -w '%{http_code}\n' http://$VIP/ || echo FAIL; sleep 0.1; done > /tmp/curlpoll 2>&1"
sleep 2
tun0=$(tunnels)
b0=$(built)
ex l4lb "kill -9 \$(pidof dpagent)"
echo "=== dpagent killed ==="
check "the program stays without an agent" [ "$(progid)" = "$id0" ]
i=0
until [ "$(built)" -gt "$b0" ]; do
	i=$((i+1)); [ $i -gt 30 ] && { echo "the restarted agent never built its driver" >&2; $DC logs --tail 30 l4lb >&2; exit 1; }
	sleep 1
done
id1=$(progid)
check "the restarted agent runs its own program ($id0 -> ${id1:-none})" [ -n "$id1" -a "$id1" != "$id0" ]
check "it took the pinned link over" sh -c "$DC logs --no-log-prefix l4lb 2>&1 | grep -q 'Took over the pinned XDP link'"
left=$((t0 + POLL + 3 - $(date +%s)))
[ $left -gt 0 ] && sleep $left
polls=$(ex l4lb "wc -l < /tmp/xdppoll" | tr -d '\r ')
gaps=$(ex l4lb "grep -c NONE /tmp/xdppoll || true" | tr -d '\r ')
curls=$(ex client "wc -l < /tmp/curlpoll" | tr -d '\r ')
bad=$(ex client "grep -vc '^502' /tmp/curlpoll || true" | tr -d '\r ') # popcache has no origin: 502
check "eth0 never without XDP ($gaps of $polls samples)" [ "${polls:-0}" -gt 0 -a "$gaps" = 0 ]
check "the VIP answered over the restart ($bad of $curls requests failed)" [ "${curls:-0}" -gt 0 -a "$bad" = 0 ]
check "the popcache node kept its tunnel" [ -n "$tun0" -a "$(tunnels)" = "$tun0" ]

cli --resource node --op stop --common_name $L4LB >/dev/null || true
sleep 3
check "node stop takes the program off" ex l4lb "ip -d link show dev eth0 > /tmp/link && ! grep -q prog/xdp /tmp/link"
check "node stop removes the pin" ex l4lb "! test -e $PIN"
i=0
while [ "$(tunnels)" = "$tun0" ] && [ $i -lt 15 ]; do i=$((i+1)); sleep 1; done
check "node stop removes the popcache node's tunnel" [ "$(tunnels | wc -l)" -lt "$(echo "$tun0" | wc -l)" -o -z "$(tunnels)" ]
exit $fail
