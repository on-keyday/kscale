#!/bin/sh
# Phase 6: VIP -> a CRI workload in its OWN netns (network "pod"). The kscale CNI
# plugin wires the pod (veth + 10.200.0.0/24 IP + gateway neighbor); the workload
# eBPF datapath (workloadagent; object delivered from the CP) decaps l4lb's IPIP on eth0 for the
# declared port, DNATs VIP -> pod IP and redirects into the pod; the pod's reply
# is SNATed back to the VIP on its host veth and leaves eth0 directly (DSR).
#
# Checks:
#   - VIP:8080 reaches the pod 3/3, and :8080 is NOT listening in the node netns
#     (it really is a separate netns);
#   - VIP:8081 (no pod owns it) still takes popcache's kernel path -> refused;
#   - IPIP from a non-l4lb source is not decapped (datapath counter in_not_lb_src);
#   - the datapath object comes from the CP as a dp_object (slot netdp, role
#     main = a cplane-file), and replacing it with another object keeps VIP:8080
#     serving (programs swapped under the live tcx links, maps refilled); the
#     replaced object's file is collected from the node, and the CP refuses to
#     delete the cplane-file the running entry references;
#   - with an object selected that the agent cannot run, the one embedded in the
#     agent runs until a usable one is selected (status.workload.json);
#   - cplane-file download gives an admin (not a viewer) the stored object, and
#     workloadagent --check-object tells from it whether the agent can drive it;
#   - a workload-netdp-object (deprecated) declared beside it is ignored;
#   - deleting the dp_object fences the pods (fail closed): VIP:8080 stops, the
#     pod's veth runs the built-in fence instead of the object's programs, and
#     the node's object store empties; declaring it again restores VIP:8080.
#   - a pod's /etc/resolv.conf is what dns declares (empty without dns and
#     egress), its hostname is the container's name, and its /etc/hosts has no
#     line of the node's.
#   - a container's processes have oom_score_adj 1000, with and without a memory
#     limit, above the agent's; the node's /metrics says so.
# Also runs the netdp BPF_PROG_TEST_RUN unit tests inside the privileged node.
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
POP_IP=10.5.0.4
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
store() { ex workloadnode "ls /data/dp_objects-workload 2>/dev/null; true"; }
waitstore() { # $1 shell test on "$s" (the node's dp_object store listing); up to ~30s
	i=0
	while s=$(store); ! eval "$1"; do
		i=$((i+1)); [ $i -gt 10 ] && return 1
		sleep 3
	done
}
waitlog() { # $1 regex in the workload node's log, $2 what (for the error)
	i=0
	until $DC logs workloadnode 2>&1 | grep -qE "$1"; do
		i=$((i+1)); [ $i -gt 40 ] && { echo "timed out waiting for $2" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
		sleep 3
	done
}
curl3() { # -> number of 3 VIP:8080 tries that returned workload-ok
	n=0
	for i in 1 2 3; do
		body=$(ex client "curl -s -m 3 http://$VIP:8080/" || true)
		echo "  try $i: ${body:-<no response>}" >&2
		[ "$body" = "workload-ok" ] && n=$((n+1))
	done
	echo $n
}
counter() { # sum a netdp counter across CPUs (index per the C enum)
	ex workloadnode "bpftool -j map dump name netdp_counters" |
		python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(v['value'] for e in d if e['formatted']['key']==$1 for v in e['formatted']['values']))"
}

sh ./phase3_dummy.sh
echo "=== start workload node (containerd + kscale-cni + workloadagent) ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
echo "workload node joined: $WL"
# The datapath attaches its ingress program to the bound interface (recorded now,
# attached once the object loads).
must --resource interface --op apply --node $WL --interface eth0

replaced=false
if [ -z "${E2E_AGENTS_REF:-}" ]; then # an agent of another commit may have no object of its own
	echo "=== an object the agent cannot run: the embedded one stands in ==="
	must --resource cplane-file --op upload --file-name bad.o --content /objs/lb.o
	# The declaration stays, and the push reports the refusal.
	out=$(cli --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=bad.o)
	echo "$out" | grep -q 'the object embedded in the agent runs instead' || { echo "FAIL: apply of an unusable object: $out" >&2; exit 1; }
	waitlog 'the embedded one stands in for it.*bad\.o.*no program netdp_ingress' "the embedded object to stand in"
	i=0
	until ex workloadnode 'cat /data/status.workload.json' | tr -d ' \n' |
		grep -q '"app_status":"Running","loaded_objects":\["netdp/main=embedded:netdp.o@sha256:[0-9a-f]*"\],"refused_objects":\["netdp:bad.o:'; do
		i=$((i+1)); [ $i -gt 10 ] && { echo "status file:" >&2; ex workloadnode 'cat /data/status.workload.json' >&2; exit 1; }
		sleep 2
	done
	replaced=true
	echo "ok: the embedded object runs, and the status file says so"
fi

echo "=== datapath object from the CP: dp_object slot netdp ==="
must --resource cplane-file --op upload --file-name netdp.o --content /objs/netdp.o
must --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=netdp.o
waitlog "netdp: object loaded.*dp_objects-workload/[0-9a-f]{16}-netdp\.o.*replaced=$replaced" "the dp_object to load"
echo "ok: loaded from dp_object"

if [ -z "${E2E_CP_REF:-}${E2E_AGENTS_REF:-}" ]; then # either side of another commit may not know its part
	echo "=== the selected objects, downloaded from the CP, answer whether this agent can drive them ==="
	$DC run --rm cli sh -ec '
		get() { cli --addr 10.5.0.2:9443 --data /data --resource cplane-file --op download "$@"; }
		d=$(mktemp -d)
		get --role admin --file-name netdp.o --output $d/netdp.o
		cmp $d/netdp.o /objs/netdp.o
		workloadagent --check-object $d/netdp.o
		get --role admin --file-name bad.o --output $d/bad.o
		if workloadagent --check-object $d/bad.o; then exit 1; fi
		if said=$(get --role viewer --file-name netdp.o --output $d/viewer.o 2>&1); then exit 1; fi
		echo "$said" | grep "permission denied"
		if test -e $d/viewer.o; then exit 1; fi
	' || { echo "FAIL: cplane-file download" >&2; exit 1; }
	echo "ok: downloaded, checked, and refused to a viewer"
fi

echo "=== workload-netdp-object (deprecated) beside the dp_object is ignored ==="
# Its file is delivered too, so without the precedence the agent would load it.
must --resource node-file --op apply --name netdp-legacy --node $WL --cplane-file netdp.o --save-as legacy.o
must --resource workload-netdp-object --op apply --node $WL --object legacy.o
waitlog 'workload_netdp_object ignored: dp_object declares slot netdp' "the agent to ignore workload_netdp_object"
legacy_ok=0
i=0
until ex workloadnode "test -f /data/dp_files/legacy.o"; do
	i=$((i+1)); [ $i -gt 10 ] && break
	sleep 3
done
if [ $i -le 10 ]; then
	sleep 3 # the agent acts on the delivered file at once; give it a moment
	$DC logs workloadnode 2>&1 | grep -q 'netdp: object loaded.*legacy\.o' || legacy_ok=1
else
	echo "FAIL: node_file never delivered legacy.o" >&2
fi
must --resource workload-netdp-object --op delete --node $WL
must --resource node-file --op delete --name netdp-legacy

echo "=== container apply: busybox httpd :8080, network pod ==="
must --resource container --op apply --name web --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always --network pod --ports tcp:8080 \
	--command '["sh","-c","mkdir -p /www && echo workload-ok > /www/index.html && exec httpd -f -p 8080 -h /www"]'

i=0
until $DC logs workloadnode 2>&1 | grep -q 'netdp: steered ports.*tcp:8080->10.200.0'; do
	i=$((i+1)); [ $i -gt 40 ] && { echo "port never steered" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
	sleep 3
done
$DC logs workloadnode 2>&1 | grep 'netdp: steered ports' | tail -1
echo "--- node netns must NOT have :8080 (the pod has its own netns) ---"
if ex popcache "ss -ltn 'sport = :8080' | grep -q LISTEN"; then echo "FAIL: :8080 listens in the node netns" >&2; exit 1; fi
echo "ok: no :8080 in the node netns"

echo "=== client -> VIP:8080 (expect workload-ok) ==="
ok=0
for i in 1 2 3; do
	body=$(ex client "curl -s -m 3 http://$VIP:8080/" || true)
	echo "try $i: ${body:-<no response>}"
	[ "$body" = "workload-ok" ] && ok=$((ok+1))
done

echo "=== interface applied_on is attributed per declaration ==="
# popcache and the workload node share a netns and the NIC name (eth0); each must
# show up only under its own interface declaration.
iface_out=$(cli --resource interface --op list)
iface_json=$(echo "$iface_out" | sed -n '/^{/,/^}/p')
# cli has stderr in it too: a warning there is no part of the JSON, but worth seeing.
echo "$iface_out" | sed '/^{/,/^}/d' | grep -v '^ALLOWED' || true
echo "$iface_json" | python3 -c "
import json,sys
items={i['node']: i.get('applied_on') or [] for i in json.load(sys.stdin)['items']}
for k,v in sorted(items.items()): print('  ', k, '->', v)
"
iface_ok=$(echo "$iface_json" | python3 -c "
import json,sys
items={i['node']: i.get('applied_on') or [] for i in json.load(sys.stdin)['items']}
pop='node1.popcache.dp.system.kscale.local'; wl='$WL'
print(1 if items.get(wl)==[wl] and wl not in items.get(pop,[]) and pop in items.get(pop,[]) else 0)
")

echo "=== resolv.conf, hostname and hosts are the pod's own, not the node's ==="
ident_ok=1
ident_fail() { echo "FAIL: $*" >&2; ident_ok=0; }
ex workloadnode "echo '203.0.113.77 only-on-the-node.example' >> /etc/hosts"
out=$(cli --resource container --op apply --name ident-dns --node workload/node1 \
	--image docker.io/library/busybox:1.37 --network pod --dns '["198.51.100.53"]')
echo "$out" | grep -q 'egress does not let' || ident_fail "a dns server that egress does not open was accepted: $out"
ident_apply() { # $1 container name, $2... more args
	name=$1; shift
	must --resource container --op apply --name "$name" --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --network pod --volumes "[\"$name:/out\"]" "$@" \
		--command '["sh","-c","cp /etc/resolv.conf /etc/hosts /proc/self/oom_score_adj /out/; echo $(cat /etc/hostname) $(hostname) $HOSTNAME > /out/names; ping -c1 -W2 $(hostname) > /out/ping 2>&1; echo $? > /out/done; exec sleep 3600"]'
}
ident_apply ident-dns --dns '["198.51.100.53","198.51.100.54"]' --egress '["dns:198.51.100.53","udp:198.51.100.54:53"]' --memory_limit_bytes 67108864
ident_apply ident-none
node_host=$(ex workloadnode hostname)
oom_ok=1
agent_score=$(ex workloadnode 'cat /proc/$(pgrep -o workloadagent)/oom_score_adj' || true)
for name in ident-dns ident-none; do
	i=0
	until ex workloadnode "test -s /volumes/$name/done"; do
		i=$((i+1)); [ $i -gt 40 ] && break
		sleep 3
	done
	ex workloadnode "cd /volumes/$name && for f in resolv.conf names hosts ping; do echo \"--- $name \$f\"; cat \$f; done" || true
	[ "$(ex workloadnode "cat /volumes/$name/names")" = "$name $name $name" ] || ident_fail "$name: hostname"
	[ "$(ex workloadnode "cat /volumes/$name/done")" = 0 ] || ident_fail "$name: its own hostname does not resolve and answer"
	ex workloadnode "grep -qE '^10\.200\.0\.[0-9]+[[:space:]]+$name\$' /volumes/$name/hosts" || ident_fail "$name: /etc/hosts does not have the pod IP for its hostname"
	ex workloadnode "grep -q localhost /volumes/$name/hosts" || ident_fail "$name: no localhost in /etc/hosts"
	if ex workloadnode "grep -qF -e only-on-the-node -e '$node_host' /volumes/$name/hosts"; then ident_fail "$name: a line of the node's /etc/hosts"; fi
	score=$(ex workloadnode "cat /volumes/$name/oom_score_adj" || true)
	echo "oom_score_adj: $name $score, workloadagent $agent_score"
	[ "$score" = 1000 ] && [ "$agent_score" -lt 1000 ] || { echo "FAIL: $name: oom_score_adj" >&2; oom_ok=0; }
	must --resource container --op delete --name "$name"
done
[ "$(ex workloadnode 'cat /volumes/ident-dns/resolv.conf')" = "$(printf 'nameserver 198.51.100.53\nnameserver 198.51.100.54')" ] || ident_fail "resolv.conf is not what dns declares"
ex workloadnode "test -f /volumes/ident-none/resolv.conf && ! test -s /volumes/ident-none/resolv.conf" || ident_fail "resolv.conf is not empty without dns and egress"

echo "=== replace the datapath object (netdp-v2.o) while serving ==="
must --resource cplane-file --op upload --file-name netdp-v2.o --content /objs/netdp.o
must --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=netdp-v2.o
waitlog 'netdp: object loaded.*-netdp-v2\.o.*replaced=true' "the object swap"
swap_ok=$(curl3)
echo "after swap: $swap_ok/3"

echo "=== the replaced object's file is collected; the running one is reported and kept ==="
gc_ok=0
waitstore 'echo "$s" | grep -qE -- "-netdp-v2\.o\$" && ! echo "$s" | grep -qE -- "-netdp\.o\$"' && gc_ok=1
echo "node store: $(store | tr '\n' ' ')"
# The control plane has the node's last batch, and the node sends one every 2s: right
# after the swap it can still name the replaced object.
stat_ok=0
for i in 1 2 3 4 5; do
	st=$(cli --resource stats --op get --common_name $WL)
	echo "$st" | grep -q 'netdp/main=netdp-v2.o@sha256:' && { stat_ok=1; break; }
	sleep 2
done
[ $stat_ok -eq 1 ] || echo "dp_object stat: $(echo "$st" | grep '@sha256:' || echo none)"

echo "=== cplane-file delete: refused for the running object, allowed once unreferenced ==="
out=$(cli --resource cplane-file --op delete --file-name netdp-v2.o)
echo "$out" | tail -1
refuse_ok=0
echo "$out" | grep -q 'in use by dp_object netdp-wl' && cli --resource cplane-file --op list | grep -q 'netdp-v2.o' && refuse_ok=1
out=$(cli --resource cplane-file --op delete --file-name netdp.o)
echo "$out" | grep -q '^ALLOWED' || { echo "FAIL: deleting the unreferenced netdp.o: $out" >&2; refuse_ok=0; }

echo "=== client -> VIP:8081 (no pod owns it; expect refused via popcache's kernel path) ==="
ex client "curl -s -m 3 -o /dev/null http://$VIP:8081/; echo \"curl exit=\$? (7=refused, 28=timeout)\"" || true

echo "=== spoofed IPIP from the client (not an l4lb front) must not be decapped ==="
before=$(counter 1)
ex client "ip tunnel add spoof mode ipip remote $POP_IP local 10.5.0.5 && ip link set spoof up && ip route replace $VIP/32 dev spoof"
ex client "curl -s -m 2 -o /dev/null http://$VIP:8080/; true"
L4LB_IP=10.5.0.3
ex client "ip route replace $VIP/32 via $L4LB_IP dev eth0; ip tunnel del spoof"
after=$(counter 1)
echo "in_not_lb_src: $before -> $after"
spoof_ok=0; [ "$after" -gt "$before" ] && spoof_ok=1

echo "=== prometheus: netdp counters exported by the workload node ==="
# scrape-metrics returns the exposition text JSON-escaped in "metrics"; pick our series.
sleep 3 # one host-metrics tick (2s) so the exported values include the requests above
# Not through cli(): it mixes stderr into the output, and a line of it can land inside the JSON.
scrape=$($DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin --resource stats --op scrape-metrics --common_name $WL 2>/tmp/scrape.err) || true
prom=$(printf '%s\n' "$scrape" | # sh's echo would expand the \n in it
	python3 -c "import json,re,sys; t=sys.stdin.read(); print(json.loads(t[re.search(r'^[{]', t, re.M).start():])['metrics'])" |
	grep -E '^ksdk_workload_netdp_(in_steered_total|in_not_lb_src_total|out_snat_total|steered_ports|egress_sessions_capacity)') || {
	echo "cannot read the metrics; stdout:"; printf '%s\n' "$scrape" | head -20 | cut -c1-300; echo "stderr:"; tail -20 /tmp/scrape.err
}
echo "$prom"
prom_ok=0
echo "$prom" | grep -qE '^ksdk_workload_netdp_in_steered_total\{[^}]*\} [1-9]' &&
	echo "$prom" | grep -qE '^ksdk_workload_netdp_out_snat_total\{[^}]*\} [1-9]' &&
	echo "$prom" | grep -qE '^ksdk_workload_netdp_steered_ports\{[^}]*\} 1$' &&
	echo "$prom" | grep -qE '^ksdk_workload_netdp_egress_sessions_capacity\{[^}]*\} 65536$' && prom_ok=1

echo "=== the container's oom_score_adj in /metrics ==="
i=0
until cli --resource stats --op scrape-metrics --common_name $WL | grep -oE 'ksdk_workload_container_oom_score_adj\{[^}]*container=.{1,2}web[^}]*\} 1000'; do
	i=$((i+1)); [ $i -gt 15 ] && { echo "FAIL: no oom_score_adj 1000 of web in /metrics" >&2; oom_ok=0; break; }
	sleep 3
done

echo "=== delete the dp_object: the pods are fenced, not opened ==="
must --resource dp-object --op delete --name netdp-wl
waitlog 'netdp: object unloaded; pod egress fenced' "the slot to unload"
fence_vip=$(curl3)
echo "VIP:8080 while fenced: $fence_vip/3"
# The fence's verdicts (all but ARP dropped) are checked by the BPF_PROG_TEST_RUN
# unit tests below; here: it is what runs on the pod's veth, and the object's
# programs are gone. (Probing pod -> node with a connection proves nothing: the
# node has no route back to the pod, so it fails with or without the fence.)
VETH=$(ex workloadnode "ls /sys/class/net" | grep -E '^ksc[0-9a-f]{12}$' | head -1)
net=$(ex workloadnode "bpftool net show dev $VETH" || true)
echo "$net" | grep tcx || true
fence_ok=0
[ "$fence_vip" -eq 0 ] && echo "$net" | grep -qE 'tcx/ingress netdp_fence' && fence_ok=1
if ex workloadnode "bpftool prog show" | grep -qE 'name netdp_(ingress|egress)'; then
	echo "FAIL: the object's programs are still loaded" >&2; fence_ok=0
fi
waitstore '[ -z "$s" ]' || { echo "FAIL: files left after unload: $(store)" >&2; fence_ok=0; }
must --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=netdp-v2.o
waitlog 'netdp: object loaded.*-netdp-v2\.o.*replaced=false' "the object to load again"
back_ok=$(curl3)
echo "VIP:8080 after declaring it again: $back_ok/3"

echo "=== netdp unit tests (BPF_PROG_TEST_RUN) inside the privileged node ==="
unit_ok=0
if (cd ../.. && CGO_ENABLED=0 go test -c -o e2e/compose/stage/netdp.test ./workload/netdp); then
	docker cp stage/netdp.test "$($DC ps -q workloadnode)":/tmp/netdp.test
	docker cp ../../workload/netdp/c/netdp.o "$($DC ps -q workloadnode)":/tmp/netdp.o
	# The binary's exit status, not grep's: a FAIL line also matches the filter.
	if ex workloadnode "mkdir -p /tmp/netdp/c && mv /tmp/netdp.o /tmp/netdp/c/ && cd /tmp/netdp && KSCALE_BPF_TEST=1 /tmp/netdp.test -test.v > /tmp/netdp.out 2>&1; rc=\$?; grep -E '^(--- |PASS|FAIL|ok)' /tmp/netdp.out; exit \$rc"; then
		unit_ok=1
	fi
	# The fence tests must have run, not skipped.
	ex workloadnode "grep -qE '^--- PASS: TestUnloadFencesEgress' /tmp/netdp.out" || { echo "FAIL: fence test did not pass" >&2; unit_ok=0; }
fi

echo "=== result ==="
fail=0
[ "$ok" -eq 3 ] && echo "PASS: 3/3 VIP:8080 reached the pod-network workload" || { echo "FAIL: $ok/3 VIP:8080"; fail=1; }
[ "$swap_ok" -eq 3 ] && echo "PASS: 3/3 VIP:8080 after replacing the datapath object" || { echo "FAIL: $swap_ok/3 after object swap"; fail=1; }
[ "$legacy_ok" -eq 1 ] && echo "PASS: workload-netdp-object ignored beside the dp_object" || { echo "FAIL: workload-netdp-object loaded beside the dp_object"; fail=1; }
[ "$gc_ok" -eq 1 ] && echo "PASS: replaced object file collected, running one kept" || { echo "FAIL: node object store wrong after the swap"; fail=1; }
[ "$stat_ok" -eq 1 ] && echo "PASS: dp_object stat reports netdp-v2.o" || { echo "FAIL: dp_object stat missing"; fail=1; }
[ "$refuse_ok" -eq 1 ] && echo "PASS: cplane-file delete refused while referenced" || { echo "FAIL: cplane-file delete guard"; fail=1; }
[ "$fence_ok" -eq 1 ] && echo "PASS: dp_object delete fenced the pod (VIP 0/3, netdp_fence on its veth, object gone, store empty)" || { echo "FAIL: unload did not fence the pod"; fail=1; }
[ "$back_ok" -eq 3 ] && echo "PASS: 3/3 VIP:8080 after declaring the dp_object again" || { echo "FAIL: $back_ok/3 after re-declaring"; fail=1; }
[ "$ident_ok" = "1" ] && echo "PASS: resolv.conf as declared, hostname and hosts not the node's" || { echo "FAIL: resolv.conf / hostname / hosts of a pod"; fail=1; }
[ "$oom_ok" = "1" ] && echo "PASS: containers have oom_score_adj 1000, above the agent" || { echo "FAIL: oom_score_adj of containers"; fail=1; }
[ "$iface_ok" = "1" ] && echo "PASS: interface applied_on attributed per declaration" || { echo "FAIL: interface applied_on mixes nodes"; fail=1; }
[ "$spoof_ok" -eq 1 ] && echo "PASS: spoofed IPIP left alone" || { echo "FAIL: spoofed IPIP not counted"; fail=1; }
[ "$prom_ok" -eq 1 ] && echo "PASS: netdp counters on /metrics" || { echo "FAIL: netdp counters not exported"; fail=1; }
[ "$unit_ok" -eq 1 ] && echo "PASS: netdp unit tests" || { echo "FAIL: netdp unit tests"; fail=1; }
exit $fail
