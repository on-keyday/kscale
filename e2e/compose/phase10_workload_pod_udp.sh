#!/bin/sh
# Phase 10: QUIC (UDP) from the client to VIP:4433 reaches a CRI workload in its
# own netns (network "pod"), through l4lb (VIP UDP is QUIC-routed: a non-17-byte
# DCID hashes the client's address, so quic-go's default CIDs land on one node)
# and the workload eBPF datapath (decap + DNAT in, SNAT out).
#
# Checks:
#   - 3/3 quicecho runs of 64 KiB to VIP:4433 come back intact. The pod's echo
#     is large enough for quic-go to batch datagrams with UDP GSO, so the SNAT
#     on the pod's host veth sees GSO skbs;
#   - udp :4433 is NOT open in the node netns (the pod has its own netns);
#   - the datapath counters in_steered and out_snat grew.
# Then reruns phase 6 so the TCP path is checked on the same build.
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
WL=node1.workload.dp.system.kscale.local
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
counter() { # sum a netdp counter across CPUs (index per the C enum)
	ex workloadnode "bpftool -j map dump name netdp_counters" |
		python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(v['value'] for e in d if e['formatted']['key']==$1 for v in e['formatted']['values']))"
}

sh ./phase3_dummy.sh
(cd ../.. && CGO_ENABLED=0 go build -o e2e/compose/stage/quicecho ./e2e/quicecho)

echo "=== start workload node (containerd + kscale-cni + workloadagent) ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
echo "workload node joined: $WL"
must --resource interface --op apply --node $WL --interface eth0

echo "=== datapath object from the CP ==="
must --resource cplane-file --op upload --file-name netdp.o --content /objs/netdp.o
must --resource node-file --op apply --name netdp-wl --node $WL --cplane-file netdp.o --save-as netdp.o
must --resource workload-netdp-object --op apply --node $WL --object netdp.o
waitlog 'netdp: object loaded.*netdp.o' "the object to load"

echo "=== container apply: quicecho on udp:4433, network pod ==="
# The binary arrives in the volume after the container starts; the command waits
# for it. Volumes live beside --data (/data -> /volumes) on the e2e node.
must --resource container --op apply --name quic --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always --network pod --ports udp:4433 \
	--volumes '["bin:/opt/bin:ro"]' \
	--command '["sh","-c","until [ -x /opt/bin/quicecho ]; do sleep 1; done; exec /opt/bin/quicecho -listen :4433"]'
i=0
until ex workloadnode "test -d /volumes/bin"; do
	i=$((i+1)); [ $i -gt 40 ] && { echo "volume dir never created" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
	sleep 3
done
# Copy then rename, so the pod never execs a half-written binary.
docker cp stage/quicecho "$($DC ps -q workloadnode)":/volumes/bin/.quicecho
ex workloadnode "chmod 755 /volumes/bin/.quicecho && mv /volumes/bin/.quicecho /volumes/bin/quicecho"
waitlog 'netdp: steered ports.*udp:4433->10.200.0' "udp:4433 to be steered"
$DC logs workloadnode 2>&1 | grep 'netdp: steered ports' | tail -1

echo "--- node netns must NOT have udp :4433 (the pod has its own netns) ---"
if ex popcache "ss -lun 'sport = :4433' | grep -q 4433"; then echo "FAIL: udp :4433 is open in the node netns" >&2; exit 1; fi
echo "ok: no udp :4433 in the node netns"

echo "=== client -> VIP:4433 over QUIC, 64 KiB echo (expect quic-ok) ==="
docker cp stage/quicecho "$($DC ps -q client)":/usr/local/bin/quicecho
steered0=$(counter 0); snat0=$(counter 4)
ok=0
for i in 1 2 3; do
	res=$(ex client "quicecho -dial $VIP:4433 -bytes 65536 -timeout 10s 2>&1" || true)
	echo "try $i: ${res:-<no output>}"
	[ "$res" = "quic-ok" ] && ok=$((ok+1))
done
steered1=$(counter 0); snat1=$(counter 4)
echo "in_steered: $steered0 -> $steered1, out_snat: $snat0 -> $snat1"
cnt_ok=0; [ "$steered1" -gt "$steered0" ] && [ "$snat1" -gt "$snat0" ] && cnt_ok=1

echo "=== result (phase 10) ==="
fail=0
[ "$ok" -eq 3 ] && echo "PASS: 3/3 QUIC 64 KiB echoes via VIP:4433 to the pod" || { echo "FAIL: $ok/3 QUIC echoes"; fail=1; }
[ "$cnt_ok" -eq 1 ] && echo "PASS: in_steered and out_snat grew" || { echo "FAIL: netdp counters did not grow"; fail=1; }
[ $fail -eq 0 ] || exit 1

echo "=== phase 6 again: the TCP path on this build ==="
sh ./phase6_workload_pod.sh
