#!/bin/sh
# Phase 17: full-size packets between pods of two nodes (peer ports across
# nodes, in IPIP). The pods keep the default MTU (1500, the NIC's), which
# leaves no room for the 20-byte outer header; the workload datapath answers a
# packet that would not fit with ICMP Fragmentation Needed, so the pods' path
# MTU discovery sizes their packets for the tunnel. Also the path MTU of a pod's
# replies from the IPv4 and the IPv6 VIP: the Fragmentation Needed or Packet Too
# Big the l4lb sends on to the node reaches the pod.
#
# Runs workload/netdp's tests with real sockets in one privileged container (no
# compose stack): two node netns joined by a veth LAN of MTU 1500, pods wired
# by the CNI's podnet.Setup, a netdp Datapath per node. Checks:
#   - 1 MiB over TCP from a pod of node A to a peer port of a pod of node B and
#     back, with segmentation offload on the pods' veths (GSO packets) and
#     without it (every full-size segment alone, too big in both directions);
#   - a UDP socket learns IP_MTU 1480 from its first full-size datagram, and a
#     datagram of that size is echoed;
#   - TestXPeerAnswersWhatNoLongerFits, TestXPeerSizesGSOBySegment
#     (BPF_PROG_TEST_RUN): the ICMP error byte for byte, and GSO packets sized
#     by their segments;
#   - TestXPeerRealOffload: UDP GSO; TCP and UDP cut into segments by the sending
#     node; TCP put together by the receiving one (GRO);
#   - TestXPeerRealHeadersNotLinear: IPIP from a node or an l4lb whose headers the
#     NIC left in page fragments is delivered (an older netdp.o drops it);
#   - TestVIPRealPathMTU (netns of its own; needs the ipip and sit modules): a
#     1 MiB download from a pod's VIP port through a link of MTU 1300 completes,
#     over IPv4 and over IPv6.
# NETDP_OBJ=<path> runs the same tests against another netdp.o (e.g. one built
# before this datapath answered too-big packets: the TCP transfers then stall
# and the phase fails).
# SYSTEM docker only; needs alpine:3 (registry access).
set -e
# Resolved before the cd below: a relative path means from where it was run.
obj=${NETDP_OBJ:+$(realpath "$NETDP_OBJ")}
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
stage=stage/phase17
rm -rf "$stage"
mkdir -p "$stage/c"
(cd ../.. && make -s -C workload/netdp/c && CGO_ENABLED=0 go test -c -o "e2e/compose/$stage/netdp.test" ./workload/netdp)
cp "${obj:-../../workload/netdp/c/netdp.o}" "$stage/c/netdp.o"

echo "=== peer ports across nodes: full-size TCP and UDP (privileged container) ==="
# The binary's exit status, not grep's: a FAIL line also matches the filter.
rc=0
docker run --rm --privileged -v "$PWD/$stage:/t" -w /t alpine:3 sh -c '
	mount -t bpf bpf /sys/fs/bpf &&
	./netdp.test -test.v -test.run "^(TestXPeerRealFullSize|TestXPeerRealOffload|TestXPeerRealHeadersNotLinear|TestXPeerAnswersWhatNoLongerFits|TestXPeerSizesGSOBySegment|TestVIPRealPathMTU)$" > out 2>&1; rc=$?
	grep -E "^ *(--- |PASS|FAIL|ok)|node [AB]:|xpeer_|path MTU" out; exit $rc' || rc=$?

echo "=== result ==="
fail=0
[ "$rc" -eq 0 ] || fail=1
for t in "TestXPeerRealFullSize/tcp" "TestXPeerRealFullSize/tcp_without_offload" "TestXPeerRealFullSize/udp" \
	"TestXPeerRealOffload" "TestXPeerRealHeadersNotLinear" \
	"TestXPeerAnswersWhatNoLongerFits" "TestXPeerSizesGSOBySegment" "TestVIPRealPathMTU/ipv4" "TestVIPRealPathMTU/ipv6"; do
	# Passed, not skipped (a SKIP also exits 0).
	if grep -qE "^ *--- PASS: $t " "$stage/out"; then
		echo "PASS: $t"
	else
		echo "FAIL: $t"
		fail=1
	fi
done
exit $fail
