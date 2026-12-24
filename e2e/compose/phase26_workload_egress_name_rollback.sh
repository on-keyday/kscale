#!/bin/sh
# Phase 26: a workload agent goes back to one from before egress by DNS name, and forward
# again, under the control plane and the netdp.o of this tree, while a pod that declares
# a name runs (docs/egress-by-name.md, "Older versions").
#
#   E2E_AGENTS_REF=<a commit before the names, e.g. $(git rev-parse e04a8dc^)> sh ./phase26_workload_egress_name_rollback.sh
#
# Every other agent is the ref's all the time. Checks:
#   - this tree's agent: the pod reaches the name's address and no other one, and
#     VIP:8080 reaches the pod;
#   - the older agent takes the pinned datapath over: VIP:8080 still reaches the pod and
#     the pod still resolves, but does not reach the address it had learned; container diff
#     says so. The older agent loads the object again when the control plane connects, and
#     with that empties the maps it does not know; what the datapath does until then is
#     TestOlderAgentEndsNames (workload/netdp);
#   - this tree's agent again: the name works, and the container was never started again.
# The DNS server is busybox's dnsd, in the client's netns.
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
PINS=/sys/fs/bpf/kscale-netdp
export E2E_WORKLOAD_FLAGS="--netdp-pin-dir $PINS"
DC="docker compose -p kscale"
VIP=192.0.2.10
DNS=10.5.0.5       # the client
WEB=203.0.113.80   # what the name answers; on the client
OTHER=203.0.113.81 # on the client too, in no answer
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
trap 'docker rm -f kscale-e2e-dnsd >/dev/null 2>&1 || true' EXIT
curl3() { # -> number of 3 VIP:8080 tries that reached the pod
	n=0
	for i in 1 2 3; do
		[ "$(ex client "curl -s -m 3 http://$VIP:8080/ok" || true)" = pod-ok ] && n=$((n+1))
	done
	echo $n
}
pod() { ex workloadnode "cat /volumes/named/state 2>/dev/null" || true; }
waitpod() { # $1 what the pod has to report, in two rounds of its loop; up to ~90s
	i=0
	while :; do
		[ "$(pod)" = "$1" ] && sleep 8 && [ "$(pod)" = "$1" ] && return 0
		i=$((i+1)); [ $i -gt 30 ] && { echo "the pod reports \"$(pod)\", want \"$1\"" >&2; return 1; }
		sleep 3
	done
}
swap() { # $1 the workloadagent to run from now on, a file in the node
	joined=$($DC logs workloadnode 2>&1 | grep -c 'pinned datapath taken over' || true)
	ex workloadnode "touch /run/e2e-agent-hold; pkill -9 -x workloadagent; while pgrep -x workloadagent >/dev/null; do sleep 1; done
		cp $1 /usr/local/bin/workloadagent.next && mv /usr/local/bin/workloadagent.next /usr/local/bin/workloadagent; rm -f /run/e2e-agent-hold"
	i=0
	until [ "$($DC logs workloadnode 2>&1 | grep -c 'pinned datapath taken over' || true)" -gt "$joined" ]; do
		i=$((i+1)); [ $i -gt 30 ] && { echo "the agent did not take the pinned datapath over" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
		sleep 1
	done
}
learned() { ex workloadnode "bpftool -j map dump pinned $PINS/map_netdp_egress_learned" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'; }

sh ./phase3_dummy.sh
[ -x stage/tree/workloadagent ] || { echo "set E2E_AGENTS_REF to a commit before egress by name (build.sh)" >&2; exit 64; }
echo "=== the name server and the destinations, on the client ==="
ex client "ip addr replace $WEB/32 dev lo; ip addr replace $OTHER/32 dev lo"
ex popcache "ip route replace $WEB/32 via $DNS; ip route replace $OTHER/32 via $DNS"
docker rm -f kscale-e2e-dnsd >/dev/null 2>&1 || true
docker run -d --name kscale-e2e-dnsd --network "container:$($DC ps -q client)" busybox:1.37 sh -c "
	mkdir /w && echo web-ok > /w/ok && httpd -p 443 -h /w && echo 'api.example.com $WEB' > /dns && exec dnsd -c /dns -t 3600 -i $DNS" >/dev/null

echo "=== workload node, with this tree's agent and netdp.o ==="
$DC --profile workload-cri up --build -d workloadnode
node=$($DC ps -q workloadnode)
ex workloadnode "cp /usr/local/bin/workloadagent /tmp/agent.older"
docker cp stage/tree/workloadagent "$node":/tmp/agent.tree
docker cp stage/tree/netdp.o "$node":/data/netdp-tree.o # /data is the cli's too
ex workloadnode "touch /run/e2e-agent-hold; pkill -9 -x workloadagent; while pgrep -x workloadagent >/dev/null; do sleep 1; done
	cp /tmp/agent.tree /usr/local/bin/workloadagent; rm -f /run/e2e-agent-hold"
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
i=0 # the list may still have the first agent, which is gone: until the push arrives
until cli --resource interface --op apply --node $WL --interface eth0 | grep -q '^ALLOWED'; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "the interface was never applied" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
must --resource cplane-file --op upload --file-name netdp.o --content /data/netdp-tree.o
must --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=netdp.o
must --resource container --op apply --name named --node workload/node1 --image docker.io/library/busybox:1.37 \
	--restart always --network pod --ports tcp:8080 --volumes '["named:/out"]' \
	--egress "[\"dns:$DNS\",\"tcp:api.example.com:443\"]" \
	--command "[\"sh\",\"-c\",\"echo start >> /out/starts; mkdir /w; echo pod-ok > /w/ok; httpd -p 8080 -h /w; while :; do d=none; nslookup -type=a api.example.com $DNS | grep -q $WEB && d=ok; w=\$(wget -T 2 -qO- http://$WEB:443/ok); o=\$(wget -T 2 -qO- http://$OTHER:443/ok); echo dns=\$d web=\${w:-none} other=\${o:-none} > /out/state.new; mv /out/state.new /out/state; sleep 1; done\"]"
named_ok=0 vip_ok=0 older_pod=0 older_vip=0 older_diff=0 back_ok=0 back_vip=0 same_ok=0
waitpod "dns=ok web=web-ok other=none" && named_ok=1
[ "$(curl3)" -eq 3 ] && vip_ok=1
echo "this tree's agent: $(pod), $(learned) learned"

echo "=== back to the older agent ==="
swap /tmp/agent.older
waitpod "dns=ok web=none other=none" && older_pod=1
[ "$(curl3)" -eq 3 ] && older_vip=1
echo "older agent: $(pod), $(learned) learned"
diff=$(cli --resource container --op diff)
echo "$diff" | grep 'named' || true
echo "$diff" | grep -q 'named egress: nothing is reachable by DNS name' && older_diff=1

echo "=== this tree's agent again ==="
swap /tmp/agent.tree
waitpod "dns=ok web=web-ok other=none" && back_ok=1
[ "$(curl3)" -eq 3 ] && back_vip=1
[ "$(ex workloadnode 'wc -l < /volumes/named/starts')" -eq 1 ] && same_ok=1

echo "=== result ==="
fail=0
res() { [ "$1" -eq 1 ] && echo "PASS: $2" || { echo "FAIL: $2"; fail=1; }; }
res $named_ok "the pod reaches the name's address and no other"
res $vip_ok "VIP:8080 reaches the pod"
res $older_vip "older agent: VIP:8080 still reaches the pod"
res $older_pod "older agent: the pod resolves, and does not reach the learned address"
res $older_diff "older agent: container diff says that names do not work there"
res $back_ok "this tree's agent again: the name works"
res $back_vip "this tree's agent again: VIP:8080 reaches the pod"
res $same_ok "the container was not started again"
[ $fail -eq 0 ] || $DC logs --tail 60 workloadnode
exit $fail
