#!/bin/sh
# Stage the static kscale binaries + eBPF objects for the compose image.
# Built on the host (the build needs the sibling ../quic-go replace, awkward inside
# a docker build context), then COPYed into a thin alpine image by the Dockerfile.
set -e
cd "$(dirname "$0")/../.."
out=e2e/compose/stage
rm -rf "$out"
mkdir -p "$out/bin" "$out/objs"
# The l4lb objects first: dpagent embeds them.
make -s -C l4lb/c embed
for b in controlplane cli dpagent popcacheagent netagent metricsgw katui workloadagent kscale-cni dnsagent; do
	CGO_ENABLED=0 go build -o "$out/bin/$b" "./cmd/$b"
done
make -s -C workload/netdp/c
cp l4lb/c/lb.o l4lb/c/init_crypto.o l4lb/c/dummy.o workload/netdp/c/netdp.o "$out/objs/"
echo "staged: $(ls "$out/bin") + objs"
