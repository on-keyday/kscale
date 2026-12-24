#!/bin/sh
# Phase 12: container local_ports — a pod-network container's TCP port published
# on the node's 127.0.0.1 only, relayed by workloadagent, with the pod's own
# egress denied by the datapath (notes/ai/2026_12_05_container_local_ports_design.md).
#
# Checks:
#   - fail closed: with no datapath object on the node, the port is NOT published
#     (no listener; the agent's log, container diff and container get say why);
#   - once the object is delivered, 127.0.0.1:18090 on the node reaches the pod's
#     httpd :8080 through the relay;
#   - it still does after the host veth gets udev's MACAddressPolicy=persistent
#     treatment (a kernel-random MAC is replaced);
#   - the node's LAN address :18090 does not answer (loopback only);
#   - the pod cannot open a connection to the node's own address (a listener on
#     0.0.0.0:2222), the datapath counts it in out_denied, and container drops shows
#     which connection it was;
#   - container egress_owner names the pod for the node's address and port that
#     a datagram of the pod left from (its egress to the client);
#   - the host route the agent installs is tagged (proto 107); a stale tagged route
#     (as left by an earlier run) is pruned on the next sync;
#   - with IP forwarding switched on in the node, a LAN client routing the pod
#     subnet via the node still cannot reach the pod (replies only go to the
#     node's own addresses);
#   - with the agent running and no CNI ADD, a pod whose guard pins are removed
#     shows in the agent's log and as ksdk_workload_pod_guard_missing 2 within
#     60 s; kscale-cni ensure-guards puts the guard back and the metric returns
#     to 0; a second run finds nothing to repair;
#   - with uid= on the entry only that user of the node gets an answer from
#     127.0.0.1:18090, and nobody reaches the pod's own address past the relay;
#   - podnet's privileged unit tests (the fence program's verdicts, the pinned
#     guard at the tail of the tcx chain, EnsureGuards healing and
#     replacing the program of another build) pass in the node;
#   - the CNI's pod guard (the fence program pinned at the tail of each pod
#     veth's tcx ingress, podnet.GuardPinDir) fences pods without the agent:
#     with workloadagent killed (-9, so its tcx links are gone and its host route
#     is left behind) and forwarding on, a pod reaches neither the node (TCP to a
#     0.0.0.0 listener, UDP) nor the LAN (UDP to the client), and the LAN
#     client's UDP routed via the node does not reach the pod; the same probes
#     do arrive once the pins are removed (so they would catch a leak); a bare
#     CNI ADD while the agent is still down fences the new pod the same way and
#     heals the first pod's guard (and, as a control, the new pod is not fenced
#     without its pins); a retried ADD puts both pods' guards back after both
#     were removed; its CNI DEL removes the veth, the IP and its own guard, and
#     leaves the other pod's; a sandbox gone without its DEL (netns and veth
#     deleted) leaves its lease, and the next ADD reclaims that IP and gets it
#     while the live pod's lease stays; the agent started again (netdp at the
#     head of the chain) steers the VIP and relays local_ports as before;
#   - stopping the agent removes its host routes, and a restarted agent publishes
#     the port again;
#   - deleting the container removes the listener and the host route to the pod.
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
POP_IP=10.5.0.4 # the node's LAN address (workloadnode shares popcache's netns)
WL=node1.workload.dp.system.kscale.local
HOSTPORT=18090
VIP=192.0.2.10
VIPPORT=8082 # the same pod also serves the VIP (a port of its own: a container
             # port cannot be in both ports and local_ports)
CLIENT_IP=10.5.0.5
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
waitlog() { # $1 regex in the workload node's log, $2 what (for the error)
	i=0
	until $DC logs workloadnode 2>&1 | grep -qE "$1"; do
		i=$((i+1)); [ $i -gt 40 ] && { echo "timed out waiting for $2" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
		sleep 3
	done
}
listening() { ex workloadnode "ss -ltnH 'sport = :$HOSTPORT'" | grep -q LISTEN; }
counter() { # sum a netdp counter across CPUs (index per the C enum)
	ex workloadnode "bpftool -j map dump name netdp_counters" |
		python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(v['value'] for e in d if e['formatted']['key']==$1 for v in e['formatted']['values']))"
}
C_OUT_DENIED=7

sh ./phase3_dummy.sh
echo "=== start workload node (containerd + kscale-cni + workloadagent) ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
echo "workload node joined: $WL"
must --resource interface --op apply --node $WL --interface eth0

CLIENT_IP=$(ex client "hostname -i" | tr -d '\r' | cut -d' ' -f1)
echo "=== container apply: busybox httpd :8080 (local_ports tcp:$HOSTPORT:8080) and :$VIPPORT (VIP), network pod (no datapath object yet) ==="
apply_lp() { # $1 local_ports
	must --resource container --op apply --name lp --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --network pod --local-ports "$1" --ports tcp:$VIPPORT \
		--egress "udp:$CLIENT_IP/32:9999" \
		--command '["sh","-c","mkdir -p /www && echo local-ok > /www/index.html && httpd -p '$VIPPORT' -h /www && exec httpd -f -p 8080 -h /www"]'
}
apply_lp tcp:$HOSTPORT:8080
waitlog 'localport: not published.*container=lp .*local_ports not published' "the fail-closed report"
closed_ok=1
if listening; then echo "FAIL: :$HOSTPORT listens before the datapath fences the pod" >&2; closed_ok=0; fi
# The container waits for the datapath too: diff has both reasons, and so has get.
diff_out=$(cli --resource container --op diff | grep ' lp: ' || true)
echo "$diff_out"
get_out=$(cli --resource container --op get --name lp)
reason_ok=1
for want in 'LocalPorts/PodNotFenced: local_ports not published' 'PodNetwork/NotInDatapath: '; do
	echo "$diff_out" | grep -q "$want" || { echo "FAIL: container diff lacks: $want" >&2; reason_ok=0; }
	echo "$get_out" | grep -q "$want" || { echo "FAIL: container get lacks: $want" >&2; echo "$get_out" >&2; reason_ok=0; }
done
echo "fail closed: listening=$([ $closed_ok -eq 1 ] && echo no || echo yes)"

echo "=== deliver the datapath object ==="
must --resource cplane-file --op upload --file-name netdp.o --content /objs/netdp.o
must --resource node-file --op apply --name netdp-wl --node $WL --cplane-file netdp.o --save-as netdp.o
must --resource workload-netdp-object --op apply --node $WL --object netdp.o
waitlog "localport: published ports.*127.0.0.1:$HOSTPORT->10.200.0" "the relay to publish"
line=$($DC logs workloadnode 2>&1 | grep 'localport: published ports' | tail -1)
echo "$line"
POD_IP=$(echo "$line" | grep -oE "127.0.0.1:$HOSTPORT->10\.200\.0\.[0-9]+" | sed 's/.*->//')
echo "pod IP: $POD_IP"

echo "=== node 127.0.0.1:$HOSTPORT -> pod httpd ==="
body=$(ex workloadnode "curl -s -m 3 http://127.0.0.1:$HOSTPORT/" || true)
echo "body: ${body:-<no response>}"
reach_ok=0; [ "$body" = "local-ok" ] && reach_ok=1
vipget() { ex client "curl -s -m 3 http://$VIP:$VIPPORT/" || true; }
body=$(vipget)
echo "client -> VIP:$VIPPORT: ${body:-<no response>}"
vip_ok=0; [ "$body" = "local-ok" ] && vip_ok=1
diff_out=$(cli --resource container --op diff)
if echo "$diff_out" | grep -q ' lp: ' || ! echo "$diff_out" | grep -q '^ALLOWED'; then echo "FAIL: container diff not clean once published: $diff_out" >&2; reason_ok=0; fi

echo "=== udev MACAddressPolicy=persistent: rewrite the host veth MAC if the kernel picked it ==="
# systemd-udev (99-default.link) replaces a kernel-random MAC (addr_assign_type 1)
# on every new link; the pod's permanent gateway neighbor then points at the old
# MAC and the pod's replies are dropped by the node (g1, 2026-12-05). The node
# container here has no udev, so do what it would do.
UVETH=$(ex workloadnode "ip -4 route show $POD_IP/32" | grep -oE 'dev ksc[0-9a-f]+' | cut -d' ' -f2)
atype=$(ex workloadnode "cat /sys/class/net/$UVETH/addr_assign_type")
echo "veth $UVETH addr_assign_type=$atype"
[ "$atype" = 1 ] && ex workloadnode "ip link set $UVETH address 02:ee:ee:ee:ee:01"
body=$(ex workloadnode "curl -s -m 3 http://127.0.0.1:$HOSTPORT/" || true)
echo "body after udev: ${body:-<no response>}"
udev_ok=0; [ "$body" = "local-ok" ] && udev_ok=1

echo "=== client -> node LAN $POP_IP:$HOSTPORT (must not answer) ==="
lan_ok=1
if ex client "curl -s -m 3 -o /dev/null http://$POP_IP:$HOSTPORT/"; then echo "FAIL: reachable from the LAN" >&2; lan_ok=0; fi

echo "=== pod -> node $POP_IP:2222 (must be denied by the datapath) ==="
ex workloadnode "rm -f /tmp/p12-got; nc -l -p 2222 > /tmp/p12-got 2>/dev/null & echo \$! > /tmp/p12-nc.pid; sleep 1"
NS=$(ex workloadnode "for n in \$(ip netns list | cut -d' ' -f1); do ip -n \$n -4 -o addr | grep -q ' $POD_IP/' && echo \$n; done" | head -1)
echo "pod netns: ${NS:-<not found>}"
before=$(counter $C_OUT_DENIED)
egress_ok=0
if [ -n "$NS" ]; then
	if ex workloadnode "echo leak | ip netns exec $NS nc -w 2 $POP_IP 2222"; then :; fi
	got=$(ex workloadnode "cat /tmp/p12-got 2>/dev/null; true")
	after=$(counter $C_OUT_DENIED)
	echo "listener got: '${got}', out_denied: $before -> $after"
	[ -z "$got" ] && [ "$after" -gt "$before" ] && egress_ok=1
fi
ex workloadnode "kill \$(cat /tmp/p12-nc.pid) 2>/dev/null; rm -f /tmp/p12-nc.pid; true"
drops_out=$(cli --resource container --op drops --name lp)
echo "$drops_out"
drops_ok=0
echo "$drops_out" | grep -qE " lp: out_denied tcp $POD_IP:[0-9]+ to $POP_IP:2222 packets=[1-9]" && drops_ok=1

echo "=== pod -> client $CLIENT_IP:9999/udp: whose is the node's port it left from ==="
owner_ok=0
if [ -n "$NS" ]; then
	ex workloadnode "echo hello | ip netns exec $NS nc -u -w 1 $CLIENT_IP 9999; true"
	SNAT_PORT=$(ex workloadnode "bpftool -j map dump name netdp_snat" | python3 -c "
import json, socket, sys
for e in json.load(sys.stdin):
    k, v = e['formatted']['key'], e['formatted']['value']
    if socket.ntohs(k['remote_port']) == 9999: print(socket.ntohs(v['snat_port']))")
	owner_out=$(cli --resource container --op egress_owner --source "$POP_IP:${SNAT_PORT:-0}" --at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --remote "$CLIENT_IP")
	echo "$owner_out"
	echo "$owner_out" | grep -qE " lp: udp $POP_IP:$SNAT_PORT to $CLIENT_IP:9999 pod=$POD_IP:[0-9]+ sandbox=[0-9a-f]+ first=[0-9T:Z-]+ last=[0-9T:Z-]+ open" && owner_ok=1
	# Never handed out: nobody, or not known while the record is younger than the window.
	cli --resource container --op egress_owner --source "$POP_IP:1" --at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --within 1s |
		grep -q "no container sent from $POP_IP:1 in that time" || owner_ok=0
fi

echo "=== host route is tagged; a stale tagged route is pruned ==="
VETH=$(ex workloadnode "ip -4 route show $POD_IP/32" | grep -oE 'dev ksc[0-9a-f]+' | cut -d' ' -f2)
echo "veth: ${VETH:-<none>}"
tag_ok=0
ex workloadnode "ip -4 route show $POD_IP/32 proto 107" | grep -q . && tag_ok=1
ex workloadnode "ip route add 10.200.0.250/32 dev $VETH proto 107"
i=0
while ex workloadnode "ip -4 route show 10.200.0.250/32" | grep -q .; do
	i=$((i+1)); [ $i -gt 10 ] && break
	sleep 2
done
prune_ok=1
if ex workloadnode "ip -4 route show 10.200.0.250/32" | grep -q .; then echo "FAIL: stale tagged route not pruned" >&2; prune_ok=0; ex workloadnode "ip route del 10.200.0.250/32"; fi

echo "=== forwarding on: LAN client routing $POD_IP via the node must not reach the pod ==="
fwd_was=$(ex workloadnode "cat /proc/sys/net/ipv4/ip_forward")
ex workloadnode "echo 1 > /proc/sys/net/ipv4/ip_forward"
ex client "ip route replace 10.200.0.0/24 via $POP_IP"
fwd_ok=1
if ex client "curl -s -m 3 -o /dev/null http://$POD_IP:8080/"; then echo "FAIL: pod reachable through the node's forwarding" >&2; fwd_ok=0; fi
# One-way UDP needs no reply, so only the guard's no-forward program stops it.
ex workloadnode "rm -f /tmp/f-in; ip netns exec $NS nc -u -l -p 2226 > /tmp/f-in 2>/dev/null & echo \$! > /tmp/f.pid; sleep 1"
ex client "echo leak | nc -u -w 1 $POD_IP 2226; true" >/dev/null 2>&1
sleep 1
fin=$(ex workloadnode "cat /tmp/f-in; kill \$(cat /tmp/f.pid) 2>/dev/null; true")
[ -n "$fin" ] && { echo "FAIL: forwarded UDP from the LAN reached the pod" >&2; fwd_ok=0; }
ex client "ip route del 10.200.0.0/24 via $POP_IP; true"
ex workloadnode "echo $fwd_was > /proc/sys/net/ipv4/ip_forward"
echo "forwarded path blocked: $([ $fwd_ok -eq 1 ] && echo yes || echo no) (ip_forward restored to $fwd_was)"

echo "=== guard pins removed while the agent runs: log and /metrics say so; ensure-guards repairs ==="
GUARD_DIR=/sys/fs/bpf/kscale-cni/guard
progs_on() { ex workloadnode "bpftool net show dev $VETH" | grep -cE "kscale_guard|kscale_nofwd" || true; }
node_metrics() {
	cli --resource stats --op scrape-metrics --common_name $WL |
		python3 -c "import json,re,sys; t=sys.stdin.read(); print(json.loads(t[re.search(r'^[{]', t, re.M).start():])['metrics'])" 2>/dev/null
}
missing_is() { # $1 value: until ksdk_workload_pod_guard_missing has it, 60 s at most
	end=$(($(date +%s) + 60))
	until node_metrics |
		grep -E "^ksdk_workload_pod_guard_missing([{][^}]*[}])? $1\$"; do
		[ "$(date +%s)" -ge "$end" ] && { echo "FAIL: ksdk_workload_pod_guard_missing is not $1 within 60 s" >&2; return 1; }
		sleep 2
	done
}
watch_ok=1
missing_is 0 || watch_ok=0
ex workloadnode "rm -f $GUARD_DIR/$VETH $GUARD_DIR/${VETH}_fwd"
sleep 1 # the kernel may detach a moment after the unlink
n=$(progs_on)
[ "$n" = 0 ] || { echo "FAIL: $n guard programs on $VETH without their pins" >&2; watch_ok=0; }
missing_is 2 || watch_ok=0
$DC logs workloadnode 2>&1 | grep "pod guard missing" | grep "$VETH ingress" | grep "$VETH egress" || { echo "FAIL: the agent's log does not name $VETH" >&2; watch_ok=0; }
ex workloadnode "/opt/cni/bin/kscale-cni ensure-guards 2>&1" | grep "repaired: .*$VETH" || { echo "FAIL: ensure-guards does not report $VETH" >&2; watch_ok=0; }
n=$(progs_on)
[ "$n" = 2 ] || { echo "FAIL: $n guard programs on $VETH after ensure-guards, want 2" >&2; watch_ok=0; }
again=$(ex workloadnode "/opt/cni/bin/kscale-cni ensure-guards 2>&1" || echo "exit $?")
[ -z "$again" ] || { echo "FAIL: a second ensure-guards had something to say: $again" >&2; watch_ok=0; }
missing_is 0 || watch_ok=0

echo "=== podnet privileged unit tests (fence program, pinned guard, EnsureGuards) ==="
unit_ok=0
if (cd ../.. && CGO_ENABLED=0 go test -c -o e2e/compose/stage/podnet.test ./workload/podnet); then
	docker cp stage/podnet.test "$($DC ps -q workloadnode)":/tmp/podnet.test
	if ex workloadnode "/tmp/podnet.test -test.v > /tmp/podnet.out 2>&1; rc=\$?; grep -E '^(--- |PASS|FAIL|ok)' /tmp/podnet.out; exit \$rc" &&
		! ex workloadnode "grep -q -- '--- SKIP' /tmp/podnet.out"; then
		unit_ok=1
	fi
fi

echo "=== pod guard: kill -9 the agent; the CNI's pinned guard still fences the pod ==="
guardpin() { ex workloadnode "test -e $GUARD_DIR/$1 && test -e $GUARD_DIR/$1_fwd && echo 1 || echo 0"; }
unpin() { ex workloadnode "rm -f $GUARD_DIR/$1 $GUARD_DIR/$1_fwd"; }
echo "guard pinned for $VETH before: $(guardpin $VETH)"
# probe NETNS POD_IP -> "TCP-to-node UDP-to-node UDP-to-LAN UDP-from-LAN", 1 =
# arrived. One-way UDP needs no route back to the pod; the TCP needs a host
# route to the pod (the agent's, left behind by kill -9, or one the caller
# adds); the LAN client routes the pod subnet via the node (set below).
probe() {
	ex workloadnode "rm -f /tmp/g-t /tmp/g-u /tmp/g-in; nc -l -p 2222 > /tmp/g-t 2>/dev/null & echo \$! > /tmp/g.pids; nc -u -l -p 2223 > /tmp/g-u 2>/dev/null & echo \$! >> /tmp/g.pids; ip netns exec $1 nc -u -l -p 2225 > /tmp/g-in 2>/dev/null & echo \$! >> /tmp/g.pids; sleep 1"
	ex client "rm -f /tmp/g-l; nc -u -l -p 2224 > /tmp/g-l 2>/dev/null & echo \$! > /tmp/g.pids; sleep 1"
	ex workloadnode "echo leak | ip netns exec $1 nc -w 2 $POP_IP 2222; echo leak | ip netns exec $1 nc -u -w 1 $POP_IP 2223; echo leak | ip netns exec $1 nc -u -w 1 $CLIENT_IP 2224; true" >/dev/null 2>&1
	ex client "echo leak | nc -u -w 1 $2 2225; true" >/dev/null 2>&1
	sleep 1
	t=$(ex workloadnode "cat /tmp/g-t"); u=$(ex workloadnode "cat /tmp/g-u"); l=$(ex client "cat /tmp/g-l"); n=$(ex workloadnode "cat /tmp/g-in")
	ex workloadnode "kill \$(cat /tmp/g.pids) 2>/dev/null; true"; ex client "kill \$(cat /tmp/g.pids) 2>/dev/null; true"
	echo "$([ -n "$t" ] && echo 1 || echo 0) $([ -n "$u" ] && echo 1 || echo 0) $([ -n "$l" ] && echo 1 || echo 0) $([ -n "$n" ] && echo 1 || echo 0)"
}
fwd_was=$(ex workloadnode "cat /proc/sys/net/ipv4/ip_forward")
ex workloadnode "echo 1 > /proc/sys/net/ipv4/ip_forward"
ex client "ip route replace 10.200.0.0/24 via $POP_IP"
ex workloadnode "touch /run/e2e-agent-hold; pkill -9 -x workloadagent"
i=0
while ex workloadnode "pgrep -x workloadagent" >/dev/null; do i=$((i+1)); [ $i -gt 10 ] && break; sleep 1; done
agent_down=1; ex workloadnode "pgrep -x workloadagent" >/dev/null && agent_down=0
attached=$(ex workloadnode "bpftool net show dev $VETH" | grep -c netdp_egress || true)
fenced=$(ex workloadnode "bpftool net show dev $VETH" | grep -c kscale_guard || true)
stale=$(ex workloadnode "ip -4 route show $POD_IP/32 proto 107")
echo "agent down: $agent_down, netdp_egress on $VETH: $attached, guard on it: $fenced, host route left: ${stale:-<none>}"
p_guarded=$(probe $NS $POD_IP)
echo "guarded probe (tcp-node udp-node udp-lan udp-from-lan): $p_guarded"

echo "--- control: the same probes without the guard's pins must arrive ---"
unpin $VETH
p_open=$(probe $NS $POD_IP)
echo "unguarded probe (tcp-node udp-node udp-lan udp-from-lan): $p_open"

echo "--- a pod wired by a bare CNI ADD while the agent is down ---"
SBX=feedfacecafe0000000000000000000000000000000000000000000000000000
NVETH=kscfeedfacecafe
ex workloadnode "printf '%s' '{\"cniVersion\":\"1.0.0\",\"name\":\"kscale\",\"type\":\"kscale-cni\",\"subnet\":\"10.200.0.0/24\"}' > /tmp/p12-cni.json; ip netns add p12guard"
cni() { ex workloadnode "CNI_COMMAND=$1 CNI_CONTAINERID=$SBX CNI_NETNS=/var/run/netns/p12guard CNI_IFNAME=eth0 CNI_PATH=/opt/cni/bin /opt/cni/bin/kscale-cni < /tmp/p12-cni.json"; }
out=$(cni ADD || true)
NIP=$(echo "$out" | grep -oE '10\.200\.0\.[0-9]+/32' | head -1 | cut -d/ -f1)
add_guard="$(guardpin $NVETH) $(guardpin $VETH)"
echo "CNI ADD: ip ${NIP:-<none>} veth $NVETH; guards pinned (new pod, first pod healed): $add_guard"
p_new=none; p_new_open=none; readd_guard=0
if [ -n "$NIP" ]; then
	ex workloadnode "ip route add $NIP/32 dev $NVETH" # as the agent's relay route would
	p_new=$(probe p12guard $NIP)
	echo "new pod probe: $p_new"
	echo "--- control for the new pod: without its pins its probes arrive; with both pods' pins removed, a retried ADD puts both back ---"
	unpin $NVETH
	unpin $VETH
	p_new_open=$(probe p12guard $NIP)
	echo "new pod probe, no guard: $p_new_open"
	ex workloadnode "ip route del $NIP/32 dev $NVETH; true"
	cni ADD >/dev/null || echo "retried CNI ADD failed" >&2
	readd_guard="$(guardpin $NVETH) $(guardpin $VETH)"
	echo "guards pinned after the retried ADD (new pod, first pod): $readd_guard"
else
	echo "$out" >&2
fi
p_old=$(probe $NS $POD_IP)
echo "first pod probe (guard restored by the ADD): $p_old"

echo "--- its CNI DEL: veth, IP and its guard go, the first pod's guard stays ---"
del_ok=1
cni DEL >/dev/null || { echo "FAIL: CNI DEL failed" >&2; del_ok=0; }
if ex workloadnode "ip link show $NVETH" >/dev/null 2>&1; then echo "FAIL: $NVETH left after DEL" >&2; del_ok=0; fi
if ex workloadnode "grep -rl $SBX /var/lib/kscale-cni/kscale" 2>/dev/null | grep -q .; then echo "FAIL: IP of $SBX not released" >&2; del_ok=0; fi
del_guard="$(guardpin $NVETH) $(guardpin $VETH)"
echo "guards pinned after DEL (new pod, first pod): $del_guard"
[ "$del_guard" = "0 1" ] || del_ok=0

echo "--- a sandbox gone without its CNI DEL: the next ADD reclaims its IP, keeps the live pod's ---"
LEAK=deadbeef00000000000000000000000000000000000000000000000000000000
LVETH=kscdeadbeef0000
LEASES=/var/lib/kscale-cni/kscale
cniid() { ex workloadnode "CNI_COMMAND=$1 CNI_CONTAINERID=$2 CNI_NETNS=/var/run/netns/$3 CNI_IFNAME=eth0 CNI_PATH=/opt/cni/bin /opt/cni/bin/kscale-cni < /tmp/p12-cni.json"; }
reclaim_ok=0
ex workloadnode "ip netns del p12leak 2>/dev/null; ip netns add p12leak"
owner_before=$(ex workloadnode "cat $LEASES/$POD_IP 2>/dev/null; true")
LIP=$(cniid ADD $LEAK p12leak | grep -oE '10\.200\.0\.[0-9]+/32' | head -1 | cut -d/ -f1 || true)
# The sandbox goes, its DEL never comes: the netns and the veth pair are gone,
# the lease stays.
ex workloadnode "ip link del $LVETH; ip netns del p12leak; true"
leaked=$(ex workloadnode "grep -l $LEAK $LEASES/* 2>/dev/null | wc -l")
RIP=$(cniid ADD $SBX p12guard | grep -oE '10\.200\.0\.[0-9]+/32' | head -1 | cut -d/ -f1 || true)
left=$(ex workloadnode "grep -l $LEAK $LEASES/* 2>/dev/null | wc -l")
owner_after=$(ex workloadnode "cat $LEASES/$POD_IP 2>/dev/null; true")
live=0; [ -n "$owner_before" ] && [ "$owner_after" = "$owner_before" ] && live=1
echo "leaked lease ${LIP:-<none>} (files before the ADD: $leaked, after: $left); next ADD got ${RIP:-<none>}; live pod's $POD_IP lease kept: $live"
[ -n "$LIP" ] && [ "$leaked" = 1 ] && [ "$left" = 0 ] && [ "$RIP" = "$LIP" ] && [ "$live" = 1 ] && reclaim_ok=1
cniid DEL $SBX p12guard >/dev/null || echo "CNI DEL after the reclaim check failed" >&2
ex workloadnode "ip netns del p12guard; true"
ex client "ip route del 10.200.0.0/24 via $POP_IP; true"
ex workloadnode "echo $fwd_was > /proc/sys/net/ipv4/ip_forward"

guard_ok=0
[ "$agent_down" = 1 ] && [ "$attached" = 0 ] && [ "$fenced" = 1 ] && [ "$p_guarded" = "0 0 0 0" ] && guard_ok=1
control_ok=0; [ "$p_open" = "1 1 1 1" ] && control_ok=1
addguard_ok=0
[ "$add_guard" = "1 1" ] && [ "$p_new" = "0 0 0 0" ] && [ "$p_new_open" = "1 1 1 1" ] && [ "$readd_guard" = "1 1" ] && [ "$p_old" = "0 0 0 0" ] && addguard_ok=1

echo "--- start the agent again: VIP steering and the relay come back ---"
ex workloadnode "rm -f /run/e2e-agent-hold"
back_ok=0
i=0
until [ "$(ex workloadnode "curl -s -m 2 http://127.0.0.1:$HOSTPORT/" 2>/dev/null)" = local-ok ] && [ "$(vipget)" = local-ok ]; do
	i=$((i+1)); [ $i -gt 40 ] && break
	sleep 3
done
[ $i -le 40 ] && back_ok=1
echo "relay and VIP:$VIPPORT after the agent came back: $([ $back_ok -eq 1 ] && echo yes || echo no)"

echo "=== stop the agent: its host routes go; start it again: the port comes back ==="
$DC stop workloadnode >/dev/null
stop_ok=1
if ex popcache "ip -4 route show $POD_IP/32" | grep -q .; then echo "FAIL: host route to $POD_IP left after the agent stopped" >&2; stop_ok=0; fi
$DC start workloadnode >/dev/null
restart_ok=0
i=0
until ex workloadnode "curl -s -m 2 http://127.0.0.1:$HOSTPORT/" 2>/dev/null | grep -q local-ok; do
	i=$((i+1)); [ $i -gt 40 ] && break
	sleep 3
done
[ $i -le 40 ] && restart_ok=1
POD_IP=$($DC logs workloadnode 2>&1 | grep 'localport: published ports' | tail -1 | grep -oE "127.0.0.1:$HOSTPORT->10\.200\.0\.[0-9]+" | sed 's/.*->//')

echo "=== uid=: only the named user of the node gets through, by the relay and by nothing else ==="
# as UID ADDRESS -> what that user of the node gets from the pod's httpd there
as() { $DC exec -T -u "$1" workloadnode curl -s -m 3 "http://$2/" 2>/dev/null || true; }
uid_ok=1
check() { # $1 uid, $2 address, $3 body wanted, $4 what
	got=$(as "$1" "$2")
	echo "$4: uid $1 -> $2: ${got:-<no response>}"
	[ "$got" = "$3" ] || { echo "FAIL: $4: want ${3:-<no response>}" >&2; uid_ok=0; }
}
check 1234 "127.0.0.1:$HOSTPORT" local-ok "everybody's port"
check 1235 "127.0.0.1:$HOSTPORT" local-ok "everybody's port"
check 1235 "$POD_IP:8080" local-ok "everybody's port, past the relay (control)"
apply_lp tcp:$HOSTPORT:8080:uid=1234
waitlog 'localport: retargeted.*callers="uid 1234"' "the relay to take the callers"
check 1234 "127.0.0.1:$HOSTPORT" local-ok "uid=1234"
check 1235 "127.0.0.1:$HOSTPORT" "" "uid=1234"
check 0 "127.0.0.1:$HOSTPORT" "" "uid=1234"
check 0 "$POD_IP:8080" local-ok "uid=1234, past the relay as the agent's user (root here)"
check 1234 "$POD_IP:8080" "" "uid=1234, past the relay"
check 1235 "$POD_IP:8080" "" "uid=1234, past the relay"
$DC logs workloadnode 2>&1 | grep -q 'localport: connection refused.*uid=1235' || { echo "FAIL: the refused uid is not in the log" >&2; uid_ok=0; }
# The count is there from the refusal on, but one scrape through the control plane can fail.
end=$(($(date +%s) + 60))
until refused=$(node_metrics | grep -E '^ksdk_workload_local_port_refused_total[{].*reason="not_allowed"'); echo "$refused" | grep -qE ' [1-9][0-9]*$'; do
	[ "$(date +%s)" -lt $end ] || { echo "FAIL: no refused connection in /metrics; the last scrape:" >&2; cli --resource stats --op scrape-metrics --common_name $WL 2>&1 | tail -c 600 >&2; uid_ok=0; break; }
	echo "no refused connection in this scrape: $(cli --resource stats --op scrape-metrics --common_name $WL 2>&1 | grep -v '^#' | head -c 300 | tr '\n' ' ')"
	sleep 3
done
echo "metric: ${refused:-<none>}"
apply_lp tcp:$HOSTPORT:8080
i=0
until [ "$(as 1235 "$POD_IP:8080")" = local-ok ]; do i=$((i+1)); [ $i -gt 10 ] && { echo "FAIL: the gate was not removed" >&2; uid_ok=0; break; }; sleep 1; done
check 1235 "127.0.0.1:$HOSTPORT" local-ok "everybody's port again"

echo "=== delete the container: listener and host route go away ==="
must --resource container --op delete --name lp
i=0
while listening || ex workloadnode "ip -4 route show $POD_IP/32" | grep -q .; do
	i=$((i+1)); [ $i -gt 20 ] && break
	sleep 3
done
gone_ok=1
if listening; then echo "FAIL: :$HOSTPORT still listening" >&2; gone_ok=0; fi
if ex workloadnode "ip -4 route show $POD_IP/32" | grep -q .; then echo "FAIL: host route to $POD_IP left behind" >&2; gone_ok=0; fi

echo "=== result ==="
fail=0
[ "$closed_ok" -eq 1 ] && echo "PASS: not published while the pod is unfenced" || { echo "FAIL: published before the fence"; fail=1; }
[ "$reason_ok" -eq 1 ] && echo "PASS: container diff and get say why until it is published" || { echo "FAIL: container diff / get and the unpublished port"; fail=1; }
[ "$reach_ok" -eq 1 ] && echo "PASS: node 127.0.0.1:$HOSTPORT reaches the pod" || { echo "FAIL: relay did not reach the pod"; fail=1; }
[ "$vip_ok" -eq 1 ] && echo "PASS: VIP:$VIPPORT reaches the same pod" || { echo "FAIL: VIP:$VIPPORT did not reach the pod"; fail=1; }
[ "$udev_ok" -eq 1 ] && echo "PASS: still reached after udev's MAC policy" || { echo "FAIL: udev's MAC rewrite broke the relay"; fail=1; }
[ "$lan_ok" -eq 1 ] && echo "PASS: not reachable from the LAN" || { echo "FAIL: LAN reaches the relay"; fail=1; }
[ "$egress_ok" -eq 1 ] && echo "PASS: pod -> node denied (out_denied counted)" || { echo "FAIL: pod reached the node or nothing was counted"; fail=1; }
[ "$drops_ok" -eq 1 ] && echo "PASS: container drops names the pod, the reason and the destination" || { echo "FAIL: container drops lacks the denied connection"; fail=1; }
[ "$owner_ok" -eq 1 ] && echo "PASS: container egress_owner names the pod" || { echo "FAIL: container egress_owner does not name the pod"; fail=1; }
[ "$tag_ok" -eq 1 ] && echo "PASS: host route tagged proto 107" || { echo "FAIL: host route not tagged"; fail=1; }
[ "$prune_ok" -eq 1 ] && echo "PASS: stale tagged route pruned" || { echo "FAIL: stale tagged route kept"; fail=1; }
[ "$fwd_ok" -eq 1 ] && echo "PASS: forwarded path to the pod blocked" || { echo "FAIL: pod reachable via forwarding"; fail=1; }
[ "$unit_ok" -eq 1 ] && echo "PASS: podnet privileged unit tests" || { echo "FAIL: podnet unit tests failed or skipped"; fail=1; }
[ "$watch_ok" -eq 1 ] && echo "PASS: a lost guard shows in the log and /metrics; ensure-guards puts it back" || { echo "FAIL: lost guard not reported, or not repaired by ensure-guards"; fail=1; }
[ "$guard_ok" -eq 1 ] && echo "PASS: agent killed: pod reaches neither node nor LAN (pinned eBPF guard)" || { echo "FAIL: pod not fenced with the agent killed"; fail=1; }
[ "$control_ok" -eq 1 ] && echo "PASS: control: the probes arrive without the guard" || { echo "FAIL: control probes did not arrive (the probes prove nothing)"; fail=1; }
[ "$addguard_ok" -eq 1 ] && echo "PASS: bare CNI ADD fences the new pod and heals the first; a retried ADD restores both guards" || { echo "FAIL: pod from a bare CNI ADD not fenced, or guards not restored"; fail=1; }
[ "$del_ok" -eq 1 ] && echo "PASS: CNI DEL removed veth, IP and its guard, kept the other pod's" || { echo "FAIL: CNI DEL leftovers or guards changed"; fail=1; }
[ "$reclaim_ok" -eq 1 ] && echo "PASS: next ADD reclaimed the IP of a sandbox gone without DEL, kept the live pod's" || { echo "FAIL: leaked lease not reclaimed, or a live lease lost"; fail=1; }
[ "$back_ok" -eq 1 ] && echo "PASS: agent back: relay and VIP steering work again" || { echo "FAIL: relay/VIP not back after the agent restart"; fail=1; }
[ "$stop_ok" -eq 1 ] && echo "PASS: agent stop removed its host routes" || { echo "FAIL: routes outlived the agent"; fail=1; }
[ "$restart_ok" -eq 1 ] && echo "PASS: restarted agent published the port again" || { echo "FAIL: port not back after restart"; fail=1; }
[ "$uid_ok" -eq 1 ] && echo "PASS: with uid= only that user reaches the pod, and only through the relay" || { echo "FAIL: uid= lets the wrong callers through, or not the right one"; fail=1; }
[ "$gone_ok" -eq 1 ] && echo "PASS: delete removed the listener and the host route" || { echo "FAIL: leftovers after delete"; fail=1; }
exit $fail
