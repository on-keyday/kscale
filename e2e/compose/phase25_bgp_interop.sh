#!/bin/sh
# Phase 25: kscale's BGP speaker against BGP implementations that are not ours, BIRD and
# FRR. `go test ./bgp/...` has kscale's own Receiver as the peer, which shares the
# generated reader and writer with the speaker, and so its misreadings of the RFCs.
#
# Runs bgp/speaker's TestInterop once per implementation, in one container each (no
# compose stack, no network): the test starts the router in a network namespace of its own,
# joined to the speaker's by a veth, and reads the router's RIB with the router's CLI.
# The router's configuration is in bgp/speaker/interop_linux_test.go. Checks, over eBGP
# and iBGP, for IPv4 and IPv6 routes:
#   - Established, with the lower of the two hold times, and for longer than that time;
#   - AS_PATH, NEXT_HOP, MED, ORIGIN (and LOCAL_PREF on iBGP) in the RIB as announced;
#   - the speaker's reader refuses none of the UPDATEs the router sends;
#   - a withdrawn route goes, the others stay, a default route among them;
#   - when the speaker stops the router gets a Cease / Administrative Shutdown, and the
#     routes go without waiting for the hold timer.
# With an argument, bird or frr, only that one.
# SYSTEM docker only; needs registry access and Alpine's package repository.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
peers=${1:-bird frr}
# FRR 10.7.1. BIRD publishes no image: Alpine 3.25 has BIRD 3.4 (patch releases move).
FRR=quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2
ALPINE=alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
mkdir -p stage
(cd ../.. && CGO_ENABLED=0 go test -c -o e2e/compose/stage/speaker.test ./bgp/speaker)

res=0
for peer in $peers; do
	case $peer in
	frr) image=$FRR version="/usr/lib/frr/bgpd --version" ;;
	bird)
		image=kscale-e2e-bird version="bird --version"
		printf 'FROM %s\nRUN apk add --no-cache bird\n' "$ALPINE" | docker build -q -t $image - >/dev/null
		;;
	*) echo "usage: $0 [bird|frr]" >&2; exit 64 ;;
	esac
	echo "=== $peer ==="
	out=stage/bgp_interop_$peer.out
	# The test's exit status, not that of a pipe.
	rc=0
	docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN \
		--sysctl net.ipv6.conf.default.disable_ipv6=0 --sysctl net.ipv6.conf.all.disable_ipv6=0 \
		-e KSCALE_BGP_INTEROP=$peer -v "$PWD/stage/speaker.test:/speaker.test:ro" --entrypoint sh "$image" -c \
		"$version 2>&1 | sed -n 1p; exec /speaker.test -test.v -test.timeout 5m -test.run '^TestInterop\$'" >$out 2>&1 || rc=$?
	cat $out
	# Passed, not skipped (a SKIP also exits 0).
	for t in TestInterop/eBGP TestInterop/iBGP; do
		if [ $rc -eq 0 ] && grep -qE "^ *--- PASS: $t " $out; then
			echo "PASS: $peer $t"
		else
			echo "FAIL: $peer $t"
			res=1
		fi
	done
done
exit $res
