#!/bin/sh
# Phase 10: QUIC (UDP) from the client to VIP:4433 reaches a CRI workload in its
# own netns (network "pod"), through l4lb and the workload eBPF datapath (decap +
# DNAT in, SNAT out).
#
# l4lb routes VIP UDP as QUIC. A workload that does not issue QUIC-LB connection
# IDs (quicecho uses quic-go's default 4-byte CIDs) is NOT kept on one node by
# that routing: the Initial is hashed with the first DCID byte, later packets
# carry the server's CID and go elsewhere. It works here only because the l4lb
# has a single destination. On a multi-node fleet such a workload needs an
# l4_route pinning (VIP, udp, port) to its node.
#
# Checks:
#   - 3/3 quicecho runs of 64 KiB to VIP:4433 come back intact;
#   - the pod's replies leave as UDP GSO skbs (out_snat grows by far fewer than
#     the datagrams a 64 KiB echo needs), and with tx checksum offload off on
#     the node's eth0 those skbs are segmented and checksummed in software from
#     the pseudo-header seed the SNAT rewrote, so the client's Udp InCsumErrors
#     must not grow (QUIC's AEAD would hide a bad UDP checksum otherwise);
#   - in_err and out_err stay 0;
#   - udp :4433 is NOT open in the node netns (the pod has its own netns).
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
# Software checksums for what leaves the node (see the header).
ex workloadnode "ethtool -K eth0 tx off >/dev/null && ethtool -k eth0 | grep -E '^tx-checksumming'"
csumerr() { ex client "awk '/^Udp:/ { if (!h) { for (i = 1; i <= NF; i++) if (\$i == \"InCsumErrors\") c = i; h = 1 } else print \$c }' /proc/net/snmp"; }
steered0=$(counter 0); snat0=$(counter 4); inerr0=$(counter 3); outerr0=$(counter 5); csum0=$(csumerr)
ok=0
for i in 1 2 3; do
	res=$(ex client "quicecho -dial $VIP:4433 -bytes 65536 -timeout 10s 2>&1" || true)
	echo "try $i: ${res:-<no output>}"
	[ "$res" = "quic-ok" ] && ok=$((ok+1))
done
steered1=$(counter 0); snat1=$(counter 4); inerr1=$(counter 3); outerr1=$(counter 5); csum1=$(csumerr)
echo "in_steered: $steered0 -> $steered1, out_snat: $snat0 -> $snat1, in_err: $inerr0 -> $inerr1, out_err: $outerr0 -> $outerr1"
echo "client Udp InCsumErrors: $csum0 -> $csum1"
cnt_ok=0; [ "$steered1" -gt "$steered0" ] && [ "$snat1" -gt "$snat0" ] && cnt_ok=1
err_ok=0; [ "$inerr1" -eq "$inerr0" ] && [ "$outerr1" -eq "$outerr0" ] && err_ok=1
# 3 x 64 KiB needs >= 135 datagrams of <= 1452 bytes; without GSO out_snat would
# count at least that many.
gso_ok=0; [ $((snat1 - snat0)) -lt 100 ] && gso_ok=1
csum_ok=0; [ -n "$csum0" ] && [ "$csum1" -eq "$csum0" ] && csum_ok=1

echo "=== result (phase 10) ==="
fail=0
[ "$ok" -eq 3 ] && echo "PASS: 3/3 QUIC 64 KiB echoes via VIP:4433 to the pod" || { echo "FAIL: $ok/3 QUIC echoes"; fail=1; }
[ "$cnt_ok" -eq 1 ] && echo "PASS: in_steered and out_snat grew" || { echo "FAIL: netdp counters did not grow"; fail=1; }
[ "$err_ok" -eq 1 ] && echo "PASS: in_err/out_err stayed 0" || { echo "FAIL: netdp dropped packets (in_err/out_err grew)"; fail=1; }
[ "$gso_ok" -eq 1 ] && echo "PASS: replies left as GSO skbs (out_snat +$((snat1 - snat0)) < 100)" || { echo "FAIL: out_snat +$((snat1 - snat0)): replies were not GSO-batched, the GSO path went untested"; fail=1; }
[ "$csum_ok" -eq 1 ] && echo "PASS: no UDP checksum errors at the client" || { echo "FAIL: client Udp InCsumErrors $csum0 -> $csum1"; fail=1; }
[ $fail -eq 0 ] || exit 1

echo "=== phase 6 again: the TCP path on this build ==="
sh ./phase6_workload_pod.sh
