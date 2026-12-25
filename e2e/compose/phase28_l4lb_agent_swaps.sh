#!/bin/sh
# Phase 28: new connections to the VIP go on while the l4lb agent is replaced, SWAPS times
# (10) in a row; and if some do not, where their packets went.
#
# Phase 20 looks at one crash in detail. A gap of a few seconds that opens in some
# replacements only needs more of them, and a client that a SYN retransmission cannot help:
# here each connection has CONNECT_TIMEOUT (0.5 s, less than the first retransmission) and
# its own source port, by which a lost SYN is looked for behind the l4lb:
#   - "not forwarded": no tunnelled packet of it was captured at the node. If the
#     capture dropped none (its count is printed), it was lost in front of
#     or in the balancer's program (its maps, the swap, the NIC);
#   - "forwarded": the l4lb sent it on and the node did not take it (its tunnel to the
#     l4lb, the VIP on lo, the service).
# The node's tunnels and the l4lb's link are sampled over the same time. When a balancer was
# built is read from the agent's log every half second, so those times are up to a second late.
#
# E2E_CP_REF / E2E_AGENTS_REF (build.sh) run it with mixed versions. With a control plane
# from before c69ed48 it fails: that one takes a restarted l4lb off the nodes until its
# balancer runs again (docs/l4lb-xdp-link.md).
# SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
export COMPOSE_FILE=docker-compose.yml:docker-compose.agent-restart.yml
DC="docker compose -p kscale"
VIP=192.0.2.10
SWAPS=${SWAPS:-10}
CONNECT_TIMEOUT=${CONNECT_TIMEOUT:-0.5}
INTERVAL=${INTERVAL:-0.05} # between two connections, seconds
ex() { $DC exec -T "$1" sh -c "$2"; }
exd() { $DC exec -d "$1" sh -c "$2"; }
built() { $DC logs --no-log-prefix l4lb 2>&1 | grep -c 'l4lb: driver built' || true; }
now() { cut -d' ' -f1 /proc/uptime; } # one clock for this script and every container
fail=0
check() { # check NAME COMMAND...
	name=$1; shift
	if "$@"; then echo "PASS: $name"; else echo "FAIL: $name"; fail=1; fi
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sh ./phase3_dummy.sh >/dev/null

# Each line of the samplers and of the client starts with the uptime. They run until
# /tmp/stop is there.
UP="cut -d' ' -f1 /proc/uptime"
for c in client popcache l4lb; do ex $c "rm -f /tmp/stop"; done
exd popcache "tcpdump -lnni eth0 'ip proto 4' > /tmp/ipip 2> /tmp/ipip.err"
exd popcache "while [ ! -e /tmp/stop ]; do echo \"\$($UP) \$(ip -o link show type ipip | grep -v tunl0 | cut -d: -f1 | tr '\n' ' ')\"; sleep 0.05; done > /tmp/tunnels"
exd l4lb "while [ ! -e /tmp/stop ]; do echo \"\$($UP) \$(cat /sys/class/net/eth0/carrier_changes) \$(ip -d link show dev eth0 | grep -oE -m1 'prog/xdp id [0-9]+' || echo NONE)\"; sleep 0.05; done > /tmp/link"
sleep 1
exd client "p=20000; while [ ! -e /tmp/stop ]; do p=\$((p+1)); t=\$($UP)
	c=\$(curl -s --local-port \$p --connect-timeout $CONNECT_TIMEOUT -m 3 -o /dev/null -w '%{http_code}' http://$VIP/) || true
	echo \"\$t \$p \$c\"; sleep $INTERVAL; done > /tmp/conns"
sleep 3

n=0
while [ $n -lt "$SWAPS" ]; do
	n=$((n+1))
	b0=$(built)
	stop=$(now)
	ex l4lb "kill -TERM \$(pidof dpagent)"
	i=0
	until [ "$(built)" -gt "$b0" ]; do
		i=$((i+1)); [ $i -gt 120 ] && { echo "the restarted agent never built its driver" >&2; $DC logs --tail 30 l4lb >&2; exit 1; }
		sleep 0.5
	done
	echo "$n $stop $(now)" >> "$tmp/swaps"
	sleep 7 # the stats that say Running, and the control plane's next peering pass
done
for c in client popcache l4lb; do ex $c "touch /tmp/stop"; done
sleep 4
ex popcache "pkill tcpdump; sleep 1; cat /tmp/ipip" > "$tmp/ipip" || true
echo "capture: $(ex popcache "grep dropped /tmp/ipip.err" | tr -d '\r')"
ex popcache "cat /tmp/tunnels" > "$tmp/tunnels"
ex l4lb "cat /tmp/link" > "$tmp/link"
ex client "cat /tmp/conns" > "$tmp/conns"

# popcache has no origin here: 502 is its answer.
awk '$3 != "502"' "$tmp/conns" > "$tmp/lost"
sed -n 's/.*: IP 10\.5\.0\.5\.\([0-9]*\) > .*Flags \[S\].*/\1/p' "$tmp/ipip" | sort -u > "$tmp/forwarded"
awk 'FILENAME == ARGV[1] { fwd[$1] = 1; next } { print $0, ($2 in fwd) ? "forwarded" : "not-forwarded" }' "$tmp/forwarded" "$tmp/lost" > "$tmp/verdicts"
# per swap: from the old agent's stop to the next one's
awk '
FILENAME == ARGV[1] { n = $1; stop[n] = $2; ready[n] = $3; next }
{ for (i = n; i > 0 && $1 < stop[i]; i--); }
FILENAME == ARGV[2] { lost[i]++; if ($4 == "forwarded") fwd[i]++; if (!(i in first)) first[i] = $1; last[i] = $1; next }
FILENAME == ARGV[3] { if (NF < 2) { if (!(i in tf)) tf[i] = $1; tl[i] = $1 } }
END {
	if (0 in lost) printf "before the first swap: lost %d\n", lost[0]
	for (i = 1; i <= n; i++) {
		printf "swap %d: balancer built %.1f s after the stop; lost %d (forwarded %d)", i, ready[i] - stop[i], lost[i], fwd[i]
		if (i in first) printf ", from %+.1f to %+.1f s around the build", first[i] - ready[i], last[i] - ready[i]
		if (i in tf) printf "; node without a tunnel from %+.1f to %+.1f s", tf[i] - ready[i], tl[i] - ready[i]
		print ""
	}
}' "$tmp/swaps" "$tmp/verdicts" "$tmp/tunnels"

conns=$(wc -l < "$tmp/conns")
lost=$(wc -l < "$tmp/lost")
fwd=$(grep -c ' forwarded$' "$tmp/verdicts" || true)
progs=$(awk '{ print $NF }' "$tmp/link" | sort -u | grep -vc NONE || true)
check "the capture saw the connections ($(wc -l < "$tmp/forwarded") of $conns)" [ "$(wc -l < "$tmp/forwarded")" -ge $((conns * 9 / 10)) ]
check "every swap put a program of its own in ($progs programs)" [ "$progs" -gt "$SWAPS" ]
check "eth0 never without XDP" sh -c "! grep -q NONE '$tmp/link'"
check "the l4lb's link did not change" [ "$(awk '{ print $2 }' "$tmp/link" | sort -u | wc -l)" = 1 ]
check "the node kept one and the same tunnel ($(wc -l < "$tmp/tunnels") samples)" [ "$(awk '{ $1 = ""; print }' "$tmp/tunnels" | sort -u | wc -l)" = 1 -a "$(awk 'NF == 2' "$tmp/tunnels" | wc -l)" -gt 0 ]
check "no new connection lost over $SWAPS swaps ($lost of $conns lost; $fwd of them had been forwarded by the l4lb)" [ "$conns" -gt 0 -a "$lost" = 0 ]
exit $fail
