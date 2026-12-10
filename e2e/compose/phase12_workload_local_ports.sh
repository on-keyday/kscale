#!/bin/sh
# Phase 12: container local_ports — a pod-network container's TCP port published
# on the node's 127.0.0.1 only, relayed by workloadagent, with the pod's own
# egress denied by the datapath (notes/ai/2026_12_05_container_local_ports_design.md).
#
# Checks:
#   - fail closed: with no datapath object on the node, the port is NOT published
#     (no listener, the agent logs why);
#   - once the object is delivered, 127.0.0.1:18090 on the node reaches the pod's
#     httpd :8080 through the relay;
#   - it still does after the host veth gets udev's MACAddressPolicy=persistent
#     treatment (a kernel-random MAC is replaced);
#   - the node's LAN address :18090 does not answer (loopback only);
#   - the pod cannot open a connection to the node's own address (a listener on
#     0.0.0.0:2222), and the datapath counts it in out_denied;
#   - the host route the agent installs is tagged (proto 107); a stale tagged route
#     (as left by an earlier run) is pruned on the next sync;
#   - with IP forwarding switched on in the node, a LAN client routing the pod
#     subnet via the node still cannot reach the pod (replies only go to the
#     node's own addresses);
#   - the CNI's nftables pod guard (podnet.GuardTable) fences pods without the
#     agent: with workloadagent killed (-9, so its tcx links are gone and its
#     host route is left behind) and forwarding on, a pod reaches neither the
#     node (TCP to a 0.0.0.0 listener, UDP) nor the LAN (UDP to the client);
#     the same probes do arrive once the table is deleted (so they would catch
#     a leak); a pod wired by a bare CNI ADD while the agent is still down is
#     fenced the same way, the ADD having put the table back (and, as a
#     control, is not without the table); its CNI DEL
#     removes the veth and the IP and leaves the node-wide table as it was;
#     the agent started again steers the VIP and relays local_ports as before;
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

echo "=== container apply: busybox httpd :8080 (local_ports tcp:$HOSTPORT:8080) and :$VIPPORT (VIP), network pod (no datapath object yet) ==="
must --resource container --op apply --name lp --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always --network pod --local-ports tcp:$HOSTPORT:8080 --ports tcp:$VIPPORT \
	--command '["sh","-c","mkdir -p /www && echo local-ok > /www/index.html && httpd -p '$VIPPORT' -h /www && exec httpd -f -p 8080 -h /www"]'
waitlog 'localport: not published.*lp: local_ports not published' "the fail-closed report"
closed_ok=1
if listening; then echo "FAIL: :$HOSTPORT listens before the datapath fences the pod" >&2; closed_ok=0; fi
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
ex client "ip route del 10.200.0.0/24 via $POP_IP; true"
ex workloadnode "echo $fwd_was > /proc/sys/net/ipv4/ip_forward"
echo "forwarded path blocked: $([ $fwd_ok -eq 1 ] && echo yes || echo no) (ip_forward restored to $fwd_was)"

echo "=== pod guard: kill -9 the agent; the CNI's nftables table still fences the pod ==="
GUARD=kscale_pod_guard
guardrules() { ex workloadnode "nft list table inet $GUARD" 2>/dev/null | grep -c '"ksc\*"' || true; }
echo "guard rules before: $(guardrules)"
# probe NETNS -> "TCP-to-node UDP-to-node UDP-to-LAN", 1 = arrived. One-way UDP
# needs no route back to the pod; the TCP needs a host route to the pod (the
# agent's, left behind by kill -9, or one the caller adds).
probe() {
	ex workloadnode "rm -f /tmp/g-t /tmp/g-u; nc -l -p 2222 > /tmp/g-t 2>/dev/null & echo \$! > /tmp/g.pids; nc -u -l -p 2223 > /tmp/g-u 2>/dev/null & echo \$! >> /tmp/g.pids; sleep 1"
	ex client "rm -f /tmp/g-l; nc -u -l -p 2224 > /tmp/g-l 2>/dev/null & echo \$! > /tmp/g.pids; sleep 1"
	ex workloadnode "echo leak | ip netns exec $1 nc -w 2 $POP_IP 2222; echo leak | ip netns exec $1 nc -u -w 1 $POP_IP 2223; echo leak | ip netns exec $1 nc -u -w 1 $CLIENT_IP 2224; true" >/dev/null 2>&1
	sleep 1
	t=$(ex workloadnode "cat /tmp/g-t"); u=$(ex workloadnode "cat /tmp/g-u"); l=$(ex client "cat /tmp/g-l")
	ex workloadnode "kill \$(cat /tmp/g.pids) 2>/dev/null; true"; ex client "kill \$(cat /tmp/g.pids) 2>/dev/null; true"
	echo "$([ -n "$t" ] && echo 1 || echo 0) $([ -n "$u" ] && echo 1 || echo 0) $([ -n "$l" ] && echo 1 || echo 0)"
}
fwd_was=$(ex workloadnode "cat /proc/sys/net/ipv4/ip_forward")
ex workloadnode "echo 1 > /proc/sys/net/ipv4/ip_forward"
ex workloadnode "touch /run/e2e-agent-hold; pkill -9 -x workloadagent"
i=0
while ex workloadnode "pgrep -x workloadagent" >/dev/null; do i=$((i+1)); [ $i -gt 10 ] && break; sleep 1; done
agent_down=1; ex workloadnode "pgrep -x workloadagent" >/dev/null && agent_down=0
attached=$(ex workloadnode "bpftool net show dev $VETH" | grep -c netdp_egress || true)
stale=$(ex workloadnode "ip -4 route show $POD_IP/32 proto 107")
echo "agent down: $agent_down, netdp_egress on $VETH: $attached, host route left: ${stale:-<none>}"
p_guarded=$(probe $NS)
echo "guarded probe (tcp-node udp-node udp-lan): $p_guarded"
ex workloadnode "nft list table inet $GUARD" | grep counter || true

echo "--- control: the same probes without the guard table must arrive ---"
ex workloadnode "nft delete table inet $GUARD"
p_open=$(probe $NS)
echo "unguarded probe (tcp-node udp-node udp-lan): $p_open"

echo "--- a pod wired by a bare CNI ADD while the agent is down ---"
SBX=feedfacecafe0000000000000000000000000000000000000000000000000000
NVETH=kscfeedfacecafe
ex workloadnode "printf '%s' '{\"cniVersion\":\"1.0.0\",\"name\":\"kscale\",\"type\":\"kscale-cni\",\"subnet\":\"10.200.0.0/24\"}' > /tmp/p12-cni.json; ip netns add p12guard"
cni() { ex workloadnode "CNI_COMMAND=$1 CNI_CONTAINERID=$SBX CNI_NETNS=/var/run/netns/p12guard CNI_IFNAME=eth0 CNI_PATH=/opt/cni/bin /opt/cni/bin/kscale-cni < /tmp/p12-cni.json"; }
out=$(cni ADD || true)
NIP=$(echo "$out" | grep -oE '10\.200\.0\.[0-9]+/32' | head -1 | cut -d/ -f1)
add_guard=$(guardrules)
echo "CNI ADD: ip ${NIP:-<none>} veth $NVETH; guard rules: $add_guard"
p_new=none; p_new_open=none; readd_guard=0
if [ -n "$NIP" ]; then
	ex workloadnode "ip route add $NIP/32 dev $NVETH" # as the agent's relay route would
	p_new=$(probe p12guard)
	echo "new pod probe: $p_new"
	echo "--- control for the new pod: without the table its probes arrive; a retried ADD puts the table back ---"
	ex workloadnode "nft delete table inet $GUARD"
	p_new_open=$(probe p12guard)
	echo "new pod probe, no table: $p_new_open"
	ex workloadnode "ip route del $NIP/32 dev $NVETH; true"
	cni ADD >/dev/null || echo "retried CNI ADD failed" >&2
	readd_guard=$(guardrules)
	echo "guard rules after the retried ADD: $readd_guard"
else
	echo "$out" >&2
fi
p_old=$(probe $NS)
echo "first pod probe (table restored by the ADD): $p_old"

echo "--- its CNI DEL: veth and IP go, the node-wide table stays ---"
del_ok=1
cni DEL >/dev/null || { echo "FAIL: CNI DEL failed" >&2; del_ok=0; }
if ex workloadnode "ip link show $NVETH" >/dev/null 2>&1; then echo "FAIL: $NVETH left after DEL" >&2; del_ok=0; fi
if ex workloadnode "grep -rl $SBX /var/lib/kscale-cni/kscale" 2>/dev/null | grep -q .; then echo "FAIL: IP of $SBX not released" >&2; del_ok=0; fi
del_guard=$(guardrules)
echo "guard rules after DEL: $del_guard"
[ "$del_guard" = 4 ] || del_ok=0
ex workloadnode "ip netns del p12guard; true"
ex workloadnode "echo $fwd_was > /proc/sys/net/ipv4/ip_forward"

guard_ok=0
[ "$agent_down" = 1 ] && [ "$attached" = 0 ] && [ "$p_guarded" = "0 0 0" ] && guard_ok=1
control_ok=0; [ "$p_open" = "1 1 1" ] && control_ok=1
addguard_ok=0
[ "$add_guard" = 4 ] && [ "$p_new" = "0 0 0" ] && [ "$p_new_open" = "1 1 1" ] && [ "$readd_guard" = 4 ] && [ "$p_old" = "0 0 0" ] && addguard_ok=1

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
[ "$reach_ok" -eq 1 ] && echo "PASS: node 127.0.0.1:$HOSTPORT reaches the pod" || { echo "FAIL: relay did not reach the pod"; fail=1; }
[ "$vip_ok" -eq 1 ] && echo "PASS: VIP:$VIPPORT reaches the same pod" || { echo "FAIL: VIP:$VIPPORT did not reach the pod"; fail=1; }
[ "$udev_ok" -eq 1 ] && echo "PASS: still reached after udev's MAC policy" || { echo "FAIL: udev's MAC rewrite broke the relay"; fail=1; }
[ "$lan_ok" -eq 1 ] && echo "PASS: not reachable from the LAN" || { echo "FAIL: LAN reaches the relay"; fail=1; }
[ "$egress_ok" -eq 1 ] && echo "PASS: pod -> node denied (out_denied counted)" || { echo "FAIL: pod reached the node or nothing was counted"; fail=1; }
[ "$tag_ok" -eq 1 ] && echo "PASS: host route tagged proto 107" || { echo "FAIL: host route not tagged"; fail=1; }
[ "$prune_ok" -eq 1 ] && echo "PASS: stale tagged route pruned" || { echo "FAIL: stale tagged route kept"; fail=1; }
[ "$fwd_ok" -eq 1 ] && echo "PASS: forwarded path to the pod blocked" || { echo "FAIL: pod reachable via forwarding"; fail=1; }
[ "$guard_ok" -eq 1 ] && echo "PASS: agent killed: pod reaches neither node nor LAN (nftables guard)" || { echo "FAIL: pod not fenced with the agent killed"; fail=1; }
[ "$control_ok" -eq 1 ] && echo "PASS: control: the probes arrive without the guard table" || { echo "FAIL: control probes did not arrive (the probes prove nothing)"; fail=1; }
[ "$addguard_ok" -eq 1 ] && echo "PASS: bare CNI ADD restored the guard and fences the new pod" || { echo "FAIL: pod from a bare CNI ADD not fenced"; fail=1; }
[ "$del_ok" -eq 1 ] && echo "PASS: CNI DEL removed veth and IP, kept the guard" || { echo "FAIL: CNI DEL leftovers or guard changed"; fail=1; }
[ "$back_ok" -eq 1 ] && echo "PASS: agent back: relay and VIP steering work again" || { echo "FAIL: relay/VIP not back after the agent restart"; fail=1; }
[ "$stop_ok" -eq 1 ] && echo "PASS: agent stop removed its host routes" || { echo "FAIL: routes outlived the agent"; fail=1; }
[ "$restart_ok" -eq 1 ] && echo "PASS: restarted agent published the port again" || { echo "FAIL: port not back after restart"; fail=1; }
[ "$gone_ok" -eq 1 ] && echo "PASS: delete removed the listener and the host route" || { echo "FAIL: leftovers after delete"; fail=1; }
exit $fail
