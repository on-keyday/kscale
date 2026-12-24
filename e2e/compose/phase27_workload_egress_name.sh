#!/bin/sh
# Phase 27: egress by DNS name (docs/egress-by-name.md) with a real DNS server (CoreDNS), a
# real resolver (glibc's) and real connections. phase26 is about an older agent; the
# packet by packet cases are workload/netdp's tests.
#
# Checks, all from inside one pod that declares dns:$DNS, tcp:api.example.com:443 and
# tcp:big.example.com:443:
#   - api.example.com (an alias, then an address) is not reached before the pod looks it
#     up, and is after; another address, and one that the server gives for a name that is
#     not declared, are not;
#   - after the TTL a new connection is refused and the one that is open goes on; after the
#     next lookup new ones work again;
#   - big.example.com does not fit in the 512 bytes that a resolver without EDNS takes: it
#     asks again over TCP, and an address that was only in that answer is not reached
#     (dns_truncated counts it). With RES_OPTIONS=edns0 the answer comes over UDP, and
#     the same address is reached.
# SYSTEM docker only; needs registry access (coredns, debian, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
DNS=10.5.0.5       # the client
WEB=203.0.113.80   # api.example.com
OTHER=203.0.113.81 # other.example.com, which is not declared
LAST=203.0.113.140 # the last of big.example.com's 40 addresses
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
trap 'docker rm -f kscale-e2e-coredns >/dev/null 2>&1 || true' EXIT
counter() { # $1 index in netdp.c's enum counter
	ex workloadnode "bpftool -j map dump name netdp_counters" |
		python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(v['value'] for e in d if e['formatted']['key']==$1 for v in e['formatted']['values']))"
}
pod() { # $1 bash script, run in the pod
	$DC exec -T workloadnode ctr -n k8s.io tasks exec --exec-id "e2e-$(cat /proc/sys/kernel/random/uuid)" "$cid" bash -c "$1" || true
}
# dial prints "ok" if a connection to $1:443 is made and the server there sends a line back.
dial() { pod "timeout 3 bash -c 'exec 3<>/dev/tcp/$1/443 && echo ok >&3 && head -n1 <&3' 2>/dev/null || echo no"; }
tcpanswers() { docker logs kscale-e2e-coredns 2>&1 | grep -c 'big.example.com. A tcp NOERROR' || true; }
lookup() { pod "${2:-} getent ahostsv4 $1 | awk '\$2 == \"STREAM\" {print \$1}'"; }

sh ./phase3_dummy.sh
echo "=== the DNS server and the destinations (an echo server on every address), on the client ==="
ex client "for a in $WEB $OTHER $LAST; do ip addr replace \$a/32 dev lo; done"
ex popcache "for a in $WEB $OTHER $LAST; do ip route replace \$a/32 via $DNS; done"
$DC exec -d client nc -lk -p 443 -e cat
conf=$(mktemp -d)
cat >"$conf/Corefile" <<EOF
example.com {
	bind $DNS
	file /conf/zone
	log . "{name} {type} {proto} {rcode} {rsize}"
	errors
}
EOF
{
	echo '$TTL 60'
	echo '@ IN SOA ns admin 1 3600 600 86400 60'
	echo "@ IN NS ns"
	echo "ns IN A $DNS"
	echo "api IN CNAME edge"
	echo "edge IN A $WEB"
	echo "other IN A $OTHER"
	for i in $(seq 101 140); do echo "big IN A 203.0.113.$i"; done
} >"$conf/zone"
docker rm -f kscale-e2e-coredns >/dev/null 2>&1 || true
docker create --name kscale-e2e-coredns --user 0 --network "container:$($DC ps -q client)" coredns/coredns:1.12.1 -conf /conf/Corefile >/dev/null
docker cp -q "$conf" kscale-e2e-coredns:/conf
rm -r "$conf"
docker start kscale-e2e-coredns >/dev/null

echo "=== workload node and the pod ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
must --resource interface --op apply --node $WL --interface eth0
must --resource cplane-file --op upload --file-name netdp.o --content /objs/netdp.o
must --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=netdp.o
must --resource container --op apply --name named --node workload/node1 --image docker.io/library/debian:13-slim \
	--restart always --network pod --dns "[\"$DNS\"]" \
	--egress "[\"dns:$DNS\",\"tcp:api.example.com:443\",\"tcp:big.example.com:443\"]" \
	--command '["sleep","infinity"]'
i=0
until cid=$(ex workloadnode "for c in \$(ctr -n k8s.io containers ls -q); do ctr -n k8s.io containers info \$c | grep -q '\"io.kubernetes.cri.container-type\": \"container\"' && echo \$c; done; true") &&
	[ -n "$cid" ] && [ "$(lookup ns.example.com)" = $DNS ]; do
	i=$((i+1)); [ $i -gt 40 ] && { echo "the pod never resolved a name (container: ${cid:-none})" >&2; docker logs kscale-e2e-coredns >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
	sleep 3
done

fail=0
check() { # $1 what, $2 got, $3 want
	[ "$2" = "$3" ] && echo "PASS: $1" || { echo "FAIL: $1: got \"$2\", want \"$3\""; fail=1; }
}
echo "=== a name opens its addresses ==="
for a in $WEB $OTHER $LAST; do
	check "the node itself reaches $a" "$(ex workloadnode "echo ok | nc -w 3 $a 443" || true)" ok
done
check "the address is not reached before the lookup" "$(dial $WEB)" no
check "the pod resolves the declared name" "$(lookup api.example.com)" $WEB
t0=$(date +%s)
check "the address is reached after the lookup" "$(dial $WEB)" ok
check "the pod resolves the name that is not declared" "$(lookup other.example.com)" $OTHER
check "its address is not reached" "$(dial $OTHER)" no
check "an address of no lookup is not reached" "$(dial $LAST)" no

echo "=== after the TTL (60 s) ==="
# One connection from before the TTL to after it; $((...)) is what is left to wait here.
expired=$(counter 28)
pod "exec 3<>/dev/tcp/$WEB/443; echo one >&3; read -t 3 a <&3; echo \$a > /tmp/open
	sleep $((t0 + 66 - $(date +%s))); echo two >&3; read -t 3 b <&3; echo \$a \$b > /tmp/open" 2>/dev/null
[ $(($(date +%s) - t0)) -ge 65 ] || { echo "FAIL: the wait ended early"; fail=1; }
check "a connection from before goes on" "$(pod 'cat /tmp/open')" "one two"
check "a new connection is refused" "$(dial $WEB)" no
[ "$(counter 28)" -gt "$expired" ] && echo "PASS: counted in out_egress_expired" || { echo "FAIL: out_egress_expired did not grow"; fail=1; }
check "the pod looks the name up again" "$(lookup api.example.com)" $WEB
check "a new connection works again" "$(dial $WEB)" ok

echo "=== an answer too long for UDP without EDNS ==="
truncated=$(counter 32)
check "the resolver gets all 40 addresses" "$(lookup big.example.com | sort -u | wc -l | tr -d ' ')" 40
docker logs kscale-e2e-coredns 2>&1 | grep '^\(\[INFO\] \)\?big' || true
overtcp=$(tcpanswers)
[ "$overtcp" -ge 1 ] && echo "PASS: over TCP" || { echo "FAIL: not asked over TCP"; fail=1; }
[ "$(counter 32)" -gt "$truncated" ] && echo "PASS: counted in dns_truncated" || { echo "FAIL: dns_truncated did not grow"; fail=1; }
check "an address only in the TCP answer is not reached" "$(dial $LAST)" no
check "with RES_OPTIONS=edns0 the resolver gets all 40" "$(lookup big.example.com RES_OPTIONS=edns0 | sort -u | wc -l | tr -d ' ')" 40
check "not over TCP" "$(tcpanswers)" "$overtcp"
check "that address is reached" "$(dial $LAST)" ok

[ $fail -eq 0 ] || { docker logs kscale-e2e-coredns 2>&1 | tail -30; $DC logs --tail 60 workloadnode; }
exit $fail
