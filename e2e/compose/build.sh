#!/bin/sh
# Stage the static kscale binaries + eBPF objects for the compose image.
# Built on the host, then COPYed into a thin alpine image by the Dockerfile.
#
# Everything is built from the working tree, unless one of these names another commit
# (any git ref), to run a phase with mixed versions (docs/version-skew.md):
#   E2E_CP_REF      the control plane
#   E2E_AGENTS_REF  the agents and their eBPF objects
# The other clients of the control plane (metricsgw, katui) are updated after both, so they
# are of the ref too; of E2E_CP_REF if both are named. The cli and the phase scripts are
# always the working tree's. For example, a release's control plane with this tree's agents,
# and the other way round:
#   E2E_CP_REF=<release> sh ./phase6_workload_pod.sh
#   E2E_AGENTS_REF=<release> sh ./phase6_workload_pod.sh
# <release> is a commit other than the one checked out, or nothing is mixed. All agents are
# of one commit: this cannot run agents of two releases beside each other.
# Neither ref can be older than what the phase uses: a flag in docker-compose.yml that the
# ref's binary does not know keeps it from starting, and a field or resource that the ref's
# control plane does not know is dropped or refused.
#
# build_test.sh tests which commit each binary is built from.
set -e
cd "$(dirname "$0")/../.."
root=$PWD
out=$root/e2e/compose/stage
rm -rf "$out"
mkdir -p "$out/bin" "$out/objs"
refs=
trap '[ -z "$refs" ] || rm -rf "$refs"' EXIT
trap 'exit 130' INT TERM

# source_of REF: the directory to build REF from ("" = the working tree), in $src. A
# clone that borrows this repository's objects, not a `git worktree`: it leaves nothing
# in the repository, and go still stamps the binaries with the commit.
source_of() {
	src=$root
	[ -n "$1" ] || return 0
	sha=$(git rev-parse --verify --quiet "$1^{commit}") || { echo "build.sh: no commit $1" >&2; exit 1; }
	[ -n "$refs" ] || refs=$(mktemp -d)
	src=$refs/$sha
	[ -d "$src" ] && return 0
	git clone -q --shared --no-checkout "$(git rev-parse --path-format=absolute --git-common-dir)" "$src"
	git -C "$src" checkout -q --detach "$sha"
}
# revision FILE: the commit go built it from.
revision() {
	go version -m "$1" | sed -n 's/^.*vcs\.revision=//p'
}
# build NAME...: from $src. -trimpath: the build cache holds across the clone's paths.
# A binary of a ref has to say that commit, or the phase would test another mix.
build() {
	for b in "$@"; do
		if [ "$src" = "$root" ]; then
			CGO_ENABLED=0 go build -o "$out/bin/$b" "./cmd/$b"
		else
			(cd "$src" && CGO_ENABLED=0 go build -buildvcs=true -trimpath -o "$out/bin/$b" "./cmd/$b")
			got=$(revision "$out/bin/$b")
			[ "$got" = "$sha" ] || { echo "build.sh: $b was built from commit '$got', not $sha" >&2; exit 1; }
		fi
	done
}

if [ -n "${E2E_CP_REF:-}${E2E_AGENTS_REF:-}" ] &&
	[ "$(git rev-parse --verify --quiet "${E2E_CP_REF:-HEAD}^{commit}")" = "$(git rev-parse --verify --quiet "${E2E_AGENTS_REF:-HEAD}^{commit}")" ]; then
	echo "build.sh: the control plane and the agents are of the same commit: nothing is mixed but uncommitted changes" >&2
fi

source_of "${E2E_CP_REF:-}"
build controlplane

source_of ""
build cli
# Also for the phases that run this tree's netdp tests.
make -s -C workload/netdp/c
# phase25_bgp_interop.sh builds this itself; here for running the phases with a stage/
# that was built on another machine.
CGO_ENABLED=0 go test -c -o "$out/speaker.test" ./bgp/speaker

# The working tree's workloadagent beside the ref's, for a phase that changes from one to
# the other while the pods run (phase26_workload_egress_name_rollback.sh).
if [ -n "${E2E_AGENTS_REF:-}" ]; then
	mkdir -p "$out/tree"
	CGO_ENABLED=0 go build -o "$out/tree/workloadagent" ./cmd/workloadagent
	cp workload/netdp/c/netdp.o "$out/tree/"
fi

source_of "${E2E_AGENTS_REF:-}"
# The l4lb objects first: dpagent embeds them (a ref from before that has no such target).
if grep -q '^embed:' "$src/l4lb/c/Makefile"; then
	make -s -C "$src/l4lb/c" embed
else
	make -s -C "$src/l4lb/c"
fi
# Likewise workloadagent and netdp.o.
if grep -q '^embed:' "$src/workload/netdp/c/Makefile"; then
	make -s -C "$src/workload/netdp/c" embed
else
	make -s -C "$src/workload/netdp/c"
fi
build dpagent popcacheagent netagent workloadagent kscale-cni dnsagent
cp "$src/l4lb/c/lb.o" "$src/l4lb/c/init_crypto.o" "$src/l4lb/c/dummy.o" "$src/workload/netdp/c/netdp.o" "$out/objs/"

source_of "${E2E_CP_REF:-${E2E_AGENTS_REF:-}}"
build metricsgw katui

echo "staged: $(ls "$out/bin") + objs"
if [ -n "${E2E_CP_REF:-}${E2E_AGENTS_REF:-}" ]; then
	for b in controlplane cli dpagent workloadagent metricsgw; do
		echo "$b: $(go version -m "$out/bin/$b" | sed -n 's/^.*vcs\.\(revision\|modified\)=/\1 /p' | tr '\n' ' ')"
	done
fi
