#!/bin/sh
# Phase 9: l4_route (B6) — pin VIP proto:port to ONE node that is not a popcache
# backend. client -> VIP:8443 -> l4lb XDP (port_route_map hit, not the consistent
# hash) -> IPIP -> gpunode (own netns; netagent: kernel IPIP tunnel + VIP on lo)
# -> a HOST process listening on :8443 -> DSR reply.
#
# Checks:
#   - before the route, VIP:8443 goes to popcache (nothing listens there: refused);
#   - with the route, VIP:8443 reaches gpunode's host listener 3/3, and a UDP
#     datagram to VIP:7443 (not QUIC) reaches gpunode's UDP listener;
#   - VIP:80 still goes to popcache (other ports keep the hash);
#   - l4-route diff reports the ports open_port does not open, then is empty;
#   - allow_sources / deny_sources: a client that is not allowed, or is denied, gets no
#     answer over the route, and the l4lb counts the drops; an allowed one is served, and
#     so is everybody once the policy is gone; a bad CIDR is refused;
#   - deleting the route sends VIP:8443 back to popcache.
#
# Builds on phase3_dummy.sh (fresh CP, real XDP, dummy.o on veth peers, checksum
# offload off). SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
GPU=gpu1.net.dp.system.kscale.local
L4LB=node1.l4lb.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 30 gpunode l4lb >&2; exit 1; }
# curl exit codes: 0 = answered, 7 = refused (an RST came back), 28 = timeout,
# 56 = reset after the body (the nc stand-in closes without reading the request).
get() { ex client "curl -s -m 3 http://$VIP:$1/; echo \" exit=\$?\"" || true; }
# Packets the source policies dropped, -1 while the l4lb has not reported. Without
# stderr: a line of it in the middle would break the JSON.
drops() {
	$DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin --resource stats --op scrape-metrics --common_name "$L4LB" 2>/dev/null |
		python3 -c "import json,re,sys; t=sys.stdin.read(); m=json.loads(t[re.search(r'^[{]', t, re.M).start():])['metrics']; v=[l.split()[-1] for l in m.splitlines() if l.startswith('ksdk_l4lb_ebpf_source_policy_drop_total')]; print(int(float(v[0])) if v else -1)" || echo -1
}
# policy EXPECT ARGS...: apply gpu-tcp with these source arguments; VIP:8443 then gives
# EXPECT ("routed-ok" or a curl exit code).
policy() {
	want=$1; shift
	must --resource l4-route --op apply --name gpu-tcp --port tcp:8443 --node net/gpu1 "$@"
	got=$(get 8443); echo "$* -> $got"
	echo "$got" | grep -q "$want" || fail "source policy [$*]: want $want, got: $got"
}

sh ./phase3_dummy.sh

echo "=== start gpunode (netagent, own netns) ==="
# The demo seeds authorities for node1 only: a node with another name needs its
# authority before it can authenticate (as the Ansible deploy does).
must --resource authority --op apply --authority_name gpu1.net.dp.system
# node1's net agent holds the one per-app cert in /data and the demo token is
# single-use, so gpu1 gets its own data dir and a minted token (as Ansible does).
# The issue response carries the root CA's pin with the token; gpu1 enrolls only
# against that CA (bootstrap.net.ca-pin).
issued=$(cli --resource bootstrap-token --op issue --duration 5m --appName net \
	--domain net.dp.system.kscale.local --expires_period 1h) || true
field() { printf '%s' "$issued" | python3 -c 'import sys,json; t=sys.stdin.read(); print(json.loads(t[t.index("{"):]).get(sys.argv[1], ""))' "$1" || true; }
tok=$(field token)
pin=$(field ca_pin)
[ -n "$tok" ] || fail "could not mint gpu1's net token"
case "$pin" in sha256:*) ;; *) fail "the token issue returned no CA pin: '$pin'" ;; esac
$DC run --rm cli sh -c "mkdir -p /data/gpu1 && echo $tok | base64 -d > /data/gpu1/bootstrap.net.token && echo $pin > /data/gpu1/bootstrap.net.ca-pin" 2>&1 | grep -vE "Container kscale" || true
$DC --profile routed up -d gpunode
i=0
until cli --resource node --op list | grep -q "\"$GPU\""; do
	i=$((i+1)); [ $i -gt 20 ] && fail "gpunode never joined"
	sleep 3
done
must --resource interface --op apply --node $GPU --interface eth0
# Host listeners: TCP :8443 answers "routed-ok"; UDP :7443 records what arrives.
ex gpunode "cat > /r.sh <<'R'
#!/bin/sh
printf 'HTTP/1.0 200 OK\r\n\r\nrouted-ok'
R
chmod +x /r.sh"
$DC exec -d gpunode sh -c "exec nc -lk -p 8443 -e /r.sh"
$DC exec -d gpunode sh -c "exec nc -lu -p 7443 > /tmp/udp.txt"
i=0
until ex gpunode "ip -4 addr show dev lo | grep -q $VIP"; do
	i=$((i+1)); [ $i -gt 20 ] && fail "netagent never put the VIP on gpunode's lo"
	sleep 1
done
echo "gpunode: VIP on lo, tunnels: $(ex gpunode "ip -o link show type ipip | awk -F': ' '{print \$2}' | tr '\n' ' '")"

echo "=== before the route: VIP:8443 goes to popcache (no listener there) ==="
before=$(get 8443); echo "$before"
echo "$before" | grep -q 'exit=7' || fail "VIP:8443 before the route: expected refused by popcache, got: $before"

echo "=== l4-route apply: tcp:8443 and udp:7443 -> net/gpu1 ==="
# gpunode's address reaches the CP with its next stats after the interface bind;
# until then apply stores the route with a warning, and diff says that no node resolves.
must --resource l4-route --op apply --name gpu-tcp --port tcp:8443 --node net/gpu1
i=0
while d=$(cli --resource l4-route --op diff); ! echo "$d" | grep -q '^ALLOWED' || echo "$d" | grep -q 'gpu-tcp tcp:8443: no node resolves'; do
	i=$((i+1)); [ $i -gt 10 ] && fail "l4-route gpu-tcp never resolved: $d"
	sleep 2
done
must --resource l4-route --op apply --name gpu-udp --port udp:7443 --node net/gpu1
sleep 2

echo "=== client -> VIP:8443 (expect routed-ok from gpunode's host listener) ==="
ok=0
for i in 1 2 3; do
	out=$(get 8443); echo "try $i: $out"
	echo "$out" | grep -q '^routed-ok' && ok=$((ok+1))
done

echo "=== client -> VIP:7443/udp (not QUIC) ==="
ex client "echo hello-udp | nc -u -w 1 $VIP 7443; true"
sleep 1
udp=$(ex gpunode "cat /tmp/udp.txt" || true); echo "gpunode received: ${udp:-<nothing>}"

echo "=== VIP:80 still served by popcache ==="
pop=$(ex client "curl -s -m 3 -o /dev/null -w '%{http_code}' http://$VIP/" || true); echo "HTTP $pop"

echo "=== l4-route diff: no open_port yet ==="
d1=$(cli --resource l4-route --op diff); echo "$d1"
echo "$d1" | grep -q 'gpu-tcp tcp:8443: not opened by open_port' || fail "diff does not report tcp:8443 unopened"
must --resource open-port --op apply --acl_name e2e --ports '["tcp:8443","udp:7443"]'
d2=$(cli --resource l4-route --op diff); echo "$d2"
if echo "$d2" | grep -q 'gpu-'; then fail "diff still reports a route after open_port: $d2"; fi

echo "=== source policies: only allowed clients get through ==="
cip=$(ex client "ip -4 route get $VIP" | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$cip" ] || fail "no source address of the client"
i=0
until d=$(drops); [ "$d" -ge 0 ]; do
	i=$((i+1)); [ $i -gt 10 ] && fail "no source policy drop count"
	sleep 2
done
[ "$d" = 0 ] || fail "source policy drops before any policy: $d"
policy exit=28 --allow_sources '["203.0.113.0/24"]'
policy routed-ok --allow_sources "[\"203.0.113.0/24\",\"$cip\"]"
policy exit=28 --allow_sources '["0.0.0.0/0"]' --deny_sources "[\"$cip\"]"
cli --resource l4-route --op get --name gpu-tcp | grep -q "$cip" || fail "get does not show the policy"
if cli --resource l4-route --op apply --name gpu-tcp --port tcp:8443 --node net/gpu1 --allow_sources '["203.0.113.0/33"]' | grep -q '^ALLOWED'; then
	fail "a bad CIDR was accepted"
fi
policy routed-ok
i=0
until d=$(drops); [ "$d" -ge 2 ]; do
	i=$((i+1)); [ $i -gt 15 ] && fail "source policy drops: $d, want the refused clients' packets"
	sleep 2
done
echo "PASS: source policies let the allowed client in only ($d packets dropped)"

echo "=== delete the tcp route: VIP:8443 goes back to popcache ==="
must --resource l4-route --op delete --name gpu-tcp
sleep 2
after=$(get 8443); echo "$after"

echo "=== result ==="
res=0
[ "$ok" -eq 3 ] && echo "PASS: 3/3 VIP:8443 reached gpunode's host listener" || { echo "FAIL: $ok/3 VIP:8443 via the route"; res=1; }
[ "$udp" = "hello-udp" ] && echo "PASS: VIP:7443/udp reached gpunode" || { echo "FAIL: udp got '${udp}'"; res=1; }
[ -n "$pop" ] && [ "$pop" != "000" ] && echo "PASS: VIP:80 still answered by popcache (HTTP $pop)" || { echo "FAIL: VIP:80 got '$pop'"; res=1; }
echo "$after" | grep -q 'exit=7' && echo "PASS: route removed -> VIP:8443 back to popcache (refused)" || { echo "FAIL: after delete: $after"; res=1; }
exit $res
