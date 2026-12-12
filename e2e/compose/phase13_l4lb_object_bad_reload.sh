#!/bin/sh
# Phase 13: a balancer object that fails to load must not take the VIP down.
#
# l4lb used to detach its XDP program before loading the new object, so an object
# the loader rejected (verifier, truncated ELF) left nothing attached until the next
# apply. The reload is now make-before-break: the new object is loaded and its maps
# programmed while the old program runs, then swapped in with one netlink request.
#
# Checks (setup as phase 7: phase3_dummy + l4lb_object via the node file store):
#   - apply a truncated lb.o under another name: VIP:80 keeps answering, the XDP
#     prog id on l4lb's eth0 does not change, and the apply is DENIED with the
#     node's error (l4lb_object confirms its push: the reconcile status);
#   - apply a good object under a new name: the prog id changes, VIP:80 answers;
#   - across both, a poll of `ip link` in the l4lb container never sees eth0
#     without an XDP program (and sees both prog ids), and a curl loop through
#     the VIP never fails.
# SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
ex() { $DC exec -T "$1" sh -c "$2"; }
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
L4LB=node1.l4lb.dp.system.kscale.local
built() { $DC logs --no-log-prefix l4lb 2>&1 | grep -c 'l4lb: driver built' || true; }
code() { ex client "curl -s -m 3 -o /dev/null -w '%{http_code}' http://$VIP/" || true; }
progid() { ex l4lb "ip -d link show dev eth0" | grep -oE 'prog/xdp id [0-9]+' | awk '{print $3}' | head -1; }
# ship FILE from the CP container's /data to the l4lb file store as NAME.
ship() {
	must --resource cplane-file --op upload --file-name "$2" --content "$1"
	must --resource node-file --op apply --name "l4lb-$2" --node "$L4LB" --cplane-file "$2" --save-as "$2"
	i=0
	until ex l4lb "test -s /data/l4lb_files/$2"; do
		i=$((i+1)); [ $i -gt 30 ] && { echo "$2 never reached the l4lb file store" >&2; exit 1; }
		sleep 1
	done
}
wait_built() { # wait until the driver-built count exceeds $1
	i=0
	until [ "$(built)" -gt "$1" ]; do
		i=$((i+1)); [ $i -gt 30 ] && { echo "l4lb never rebuilt its driver" >&2; exit 1; }
		sleep 1
	done
}

sh ./phase3_dummy.sh >/dev/null

echo "=== declare l4lb_object (lb.o / init_crypto.o via the node file store) ==="
ship /objs/lb.o lb.o
ship /objs/init_crypto.o init_crypto.o
b0=$(built)
must --resource l4lb-object --op apply --node "$L4LB" --object lb.o --crypto-object init_crypto.o --pin-dir /sys/fs/bpf
wait_built "$b0"
id0=$(progid)
c0=$(code)
echo "running lb.o: prog id ${id0:-<none>}, HTTP $c0"

# The CP container sees the shared /data the cli uploads from.
ex cp "head -c 4096 /objs/lb.o > /data/lb-bad.o && cp /objs/lb.o /data/lb-v2.o"
ship /data/lb-bad.o lb-bad.o
ship /data/lb-v2.o lb-v2.o

# Watchers for the rest of the run: XDP presence on eth0 and VIP:80 answers.
POLL=90
t0=$(date +%s)
$DC exec -d l4lb sh -c "end=\$((\$(date +%s)+$POLL)); while [ \$(date +%s) -lt \$end ]; do ip -d link show dev eth0 | grep -oE -m1 'prog/xdp id [0-9]+' || echo NONE; sleep 0.02; done > /tmp/xdppoll 2>&1"
$DC exec -d client sh -c "end=\$((\$(date +%s)+$POLL)); while [ \$(date +%s) -lt \$end ]; do curl -s -m 2 -o /dev/null -w '%{http_code}\n' http://$VIP/ || echo FAIL; sleep 0.2; done > /tmp/curlpoll 2>&1"
sleep 2

echo "=== apply the truncated object (lb-bad.o) ==="
applied=$(cli --resource l4lb-object --op apply --node "$L4LB" --object lb-bad.o --crypto-object init_crypto.o --pin-dir /sys/fs/bpf || true)
echo "$applied" | tail -2
id1=$(progid)
c1=$(code)
echo "after lb-bad.o: prog id ${id1:-<none>}, HTTP $c1"

echo "=== apply a good object under a new name (lb-v2.o) ==="
b1=$(built)
must --resource l4lb-object --op apply --node "$L4LB" --object lb-v2.o --crypto-object init_crypto.o --pin-dir /sys/fs/bpf
wait_built "$b1"
id2=$(progid)
c2=$(code)
echo "after lb-v2.o: prog id ${id2:-<none>}, HTTP $c2"

# Let the watchers finish (each stops POLL seconds after it started).
left=$((t0 + POLL + 4 - $(date +%s)))
[ $left -gt 0 ] && sleep $left
polls=$(ex l4lb "wc -l < /tmp/xdppoll" | tr -d '\r ')
gaps=$(ex l4lb "grep -c NONE /tmp/xdppoll || true" | tr -d '\r ')
ids=$(ex l4lb "sort -u /tmp/xdppoll | tr '\n' ' '")
curls=$(ex client "wc -l < /tmp/curlpoll" | tr -d '\r ')
bad=$(ex client "grep -vc '^502' /tmp/curlpoll || true" | tr -d '\r ')
echo "xdp poll: $polls samples, $gaps without XDP; seen: $ids"
echo "curl loop: $curls requests, $bad not answered by popcache"
$DC logs --no-log-prefix l4lb 2>&1 | grep -E 'balancer object rejected|Replaced balancer XDP program' | tail -3

fail=0
[ -n "$id0" ] && [ "$c0" = "502" ] || { echo "FAIL: setup: no XDP or VIP not served (id=$id0 HTTP $c0)"; fail=1; }
echo "$applied" | grep -q '^DENIED' && echo "$applied" | grep -q 'previous object still running' &&
	echo "PASS: apply of the rejected object reported the node's failure" || { echo "FAIL: apply of the rejected object did not report the failure"; fail=1; }
[ "$id1" = "$id0" ] && echo "PASS: rejected object left prog $id0 attached" || { echo "FAIL: prog id changed on a rejected object ($id0 -> $id1)"; fail=1; }
[ "$c1" = "502" ] && echo "PASS: VIP served after the rejected object" || { echo "FAIL: VIP not served after the rejected object (HTTP $c1)"; fail=1; }
[ -n "$id2" ] && [ "$id2" != "$id0" ] && echo "PASS: good object swapped the program ($id0 -> $id2)" || { echo "FAIL: good object did not swap the program ($id0 -> $id2)"; fail=1; }
[ "$c2" = "502" ] && echo "PASS: VIP served after the good object" || { echo "FAIL: VIP not served after the good object (HTTP $c2)"; fail=1; }
case " $ids " in *" id $id0 "*) ;; *) echo "FAIL: xdp poll never saw prog $id0"; fail=1 ;; esac
case " $ids " in *" id $id2 "*) ;; *) echo "FAIL: xdp poll did not cover the swap to prog $id2"; fail=1 ;; esac
[ "${polls:-0}" -gt 0 ] && [ "$gaps" = "0" ] && echo "PASS: eth0 never without XDP ($polls samples)" || { echo "FAIL: eth0 without XDP in $gaps of $polls samples"; fail=1; }
[ "${curls:-0}" -gt 0 ] && [ "$bad" = "0" ] && echo "PASS: VIP answered all $curls requests during the reloads" || { echo "FAIL: $bad of $curls requests through the VIP failed"; fail=1; }
exit $fail
