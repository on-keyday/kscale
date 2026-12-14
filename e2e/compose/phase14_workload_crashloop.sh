#!/bin/sh
# Phase 14: a restart=always container that keeps exiting is restarted with a
# growing backoff (workload/restart.go), and container diff shows why and how
# often:
#   - the container's exit code (3) and CRI reason are listed;
#   - the restart count grows (1, then 2): the agent recreates it after a 10s,
#     then a 20s backoff (timing itself is covered by the unit tests);
#   - while it waits, diff says when it is restarted next;
#   - deleting it removes it.
#
# Same footprint as phase 5 (cp + popcache + the workload node, host network).
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }

sh ./phase3_dummy.sh
echo "=== start workload node ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && fail "workload node never joined"
	sleep 3
done

echo "=== container apply: exits 3 at once, restart always ==="
must --resource container --op apply --name crashy --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always \
	--command '["sh","-c","exit 3"]'

# wait_diff <pattern> <tries>: poll container diff (3s apart) until a line
# matches.
wait_diff() {
	n=0
	while :; do
		out=$(cli --resource container --op diff)
		echo "$out" | grep -qE "$1" && { echo "$out" | grep crashy; return 0; }
		n=$((n+1)); [ $n -gt "$2" ] && { echo "$out" >&2; fail "diff never matched: $1"; }
		sleep 3
	done
}

echo "--- first exit listed (pull + start, then the exit) ---"
wait_diff 'crashy: state=EXITED \(exit 3 ' 60
echo "--- restarted once, and waiting with a restart time ---"
wait_diff 'crashy: state=EXITED \(exit 3 [A-Za-z]*, restarts=1, restart in [0-9]+s\)' 20
echo "--- restarted twice ---"
wait_diff 'crashy: state=EXITED \(exit 3 [A-Za-z]*, restarts=2' 20

must --resource container --op delete --name crashy
i=0
until ! cli --resource container --op diff | grep -q crashy; do
	i=$((i+1)); [ $i -gt 20 ] && fail "crashy never removed"
	sleep 3
done
echo "PASS: crash loop backed off with exit code and restart count reported"
