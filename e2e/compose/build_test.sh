#!/bin/sh
# Tests which commit build.sh builds each binary from: sh e2e/compose/build_test.sh
#
# build.sh runs in a made-up repository of three commits. A stand-in for go writes a file
# that says the commit it was called in, as `go version -m` would, and one for make writes
# the objects likewise. Needs only sh and git.
set -eu
script=$(cd "$(dirname "$0")" && pwd)/build.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE E2E_CP_REF E2E_AGENTS_REF 2>/dev/null || true

mkdir -p "$tmp/fake" "$tmp/repo/e2e/compose" "$tmp/repo/l4lb/c" "$tmp/repo/workload/netdp/c"
cat >"$tmp/fake/go" <<'GO'
#!/bin/sh
if [ "$1" = version ]; then cat "$3"; exit; fi
while [ $# -gt 0 ]; do [ "$1" != -o ] || out=$2; shift; done
printf '\tbuild\tvcs.revision=%s\n\tbuild\tvcs.modified=false\n' "${FAKE_REVISION:-$(git rev-parse HEAD)}" >"$out"
GO
cat >"$tmp/fake/make" <<'MAKE'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" != -C ] || dir=$2; shift; done
for o in lb init_crypto dummy netdp; do git -C "$dir" rev-parse HEAD >"$dir/$o.o"; done
MAKE
chmod +x "$tmp/fake/go" "$tmp/fake/make"
PATH=$tmp/fake:$PATH

cd "$tmp/repo"
cp "$script" e2e/compose/build.sh
echo 'embed:' | tee l4lb/c/Makefile >workload/netdp/c/Makefile
printf '*.o\nstage/\n' >.gitignore
git init -q
git config user.name test
git config user.email test@example.invalid
git add -A
commit() { git commit -q --allow-empty -m "$1" && git rev-parse HEAD; }
A=$(commit a) B=$(commit b) TREE=$(commit tree)

fails=0
fail() { echo "FAIL $name: $*"; fails=$((fails + 1)); }
# want WHAT COMMIT: a file of stage/ is of that commit.
want() { grep -q "$2" "e2e/compose/stage/$1" || fail "$1 is not of $2: $(cat "e2e/compose/stage/$1")"; }
# mix NAME CP_REF AGENTS_REF, then the commits of the control plane, agents and clients.
mix() {
	name=$1
	E2E_CP_REF=$2 E2E_AGENTS_REF=$3 sh e2e/compose/build.sh >"$tmp/log" 2>&1 || { fail "exit $?: $(cat "$tmp/log")"; return 0; }
	want bin/controlplane "$4"
	for b in dpagent popcacheagent netagent workloadagent kscale-cni dnsagent; do want "bin/$b" "$5"; done
	for o in lb init_crypto dummy netdp; do want "objs/$o.o" "$5"; done
	for b in metricsgw katui; do want "bin/$b" "$6"; done
	want bin/cli "$TREE"
}
mix "no ref" "" "" "$TREE" "$TREE" "$TREE"
mix "an older control plane" "$A" "" "$A" "$TREE" "$A"
mix "older agents" "" "$A" "$TREE" "$A" "$A"
want tree/workloadagent "$TREE"
mix "both" "$A" "$B" "$A" "$B" "$A"
mix "a ref by name" HEAD~1 "" "$B" "$TREE" "$B"
mix "the commit checked out and older agents" HEAD "$A" "$TREE" "$A" "$TREE"
! grep -q 'nothing is mixed' "$tmp/log" || fail "says that nothing is mixed"

mix "the commit checked out" HEAD "" "$TREE" "$TREE" "$TREE"
grep -q 'nothing is mixed' "$tmp/log" || fail "does not say that nothing is mixed"
mix "one commit twice" "$A" "$A" "$A" "$A" "$A"
grep -q 'nothing is mixed' "$tmp/log" || fail "does not say that nothing is mixed"

name="a binary of another commit"
if FAKE_REVISION=$B E2E_CP_REF=$A sh e2e/compose/build.sh >"$tmp/log" 2>&1; then fail "exit 0"; fi
grep -q "controlplane was built from commit '$B', not $A" "$tmp/log" || fail "$(cat "$tmp/log")"

name="no such commit"
if E2E_AGENTS_REF=mian sh e2e/compose/build.sh >"$tmp/log" 2>&1; then fail "exit 0"; fi
grep -q 'no commit mian' "$tmp/log" || fail "$(cat "$tmp/log")"

[ "$fails" = 0 ] && echo ok
