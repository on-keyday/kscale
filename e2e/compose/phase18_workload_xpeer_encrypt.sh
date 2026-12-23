#!/bin/sh
# Phase 18: encrypted peer connections between pods of two nodes
# (netdp.RequireEncryption). Runs workload/netdp's TestXPeerRealEncrypted in one
# privileged container (no compose stack): two node netns and a third host on a
# bridged LAN, with a capture on the LAN. It first shows that IPIP is readable
# on the LAN and can be forged from a node's address, then that with encryption
# required neither holds, that nothing leaves for a node without a key, that
# full-size transfers complete, and that an agent restart keeps the key and the
# connections. Also the BPF_PROG_TEST_RUN and unit tests of the same code.
#
# SYSTEM docker only; needs alpine:3 (registry access) and the kernel's
# wireguard and bridge modules (loaded on demand).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
stage=stage/phase18
rm -rf "$stage"
mkdir -p "$stage/c"
(cd ../.. && make -s -C workload/netdp/c && CGO_ENABLED=0 go test -c -o "e2e/compose/$stage/netdp.test" ./workload/netdp)
cp ../../workload/netdp/c/netdp.o "$stage/c/netdp.o"

echo "=== encrypted peer ports across nodes (privileged container) ==="
rc=0
docker run --rm --privileged -v "$PWD/$stage:/t" -w /t alpine:3 sh -c '
	mount -t bpf bpf /sys/fs/bpf &&
	./netdp.test -test.v -test.run "'"${RUN:-^(TestXPeerRealEncrypted|TestXPeerRequiredEncryption|TestXPeerEncryptionRefusesOldObject|TestKeyedRemotes|TestWantWGPeers)$}"'" > out 2>&1; rc=$?
	grep -E "^ *(--- |PASS|FAIL|ok|panic)|_test.go:" out; exit $rc' || rc=$?

echo "=== result ==="
fail=0
[ "$rc" -eq 0 ] || fail=1
# Passed, not skipped (a SKIP also exits 0).
if [ -z "${RUN:-}" ]; then
	for t in TestXPeerRealEncrypted TestXPeerRequiredEncryption TestXPeerEncryptionRefusesOldObject TestKeyedRemotes TestWantWGPeers; do
		if grep -qE "^--- PASS: $t " "$stage/out"; then
			echo "PASS: $t"
		else
			echo "FAIL: $t"
			fail=1
		fi
	done
fi
echo "skipped: $(grep -cE '^ *--- SKIP' "$stage/out" || true)"
exit $fail
