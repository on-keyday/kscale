#!/bin/sh
# Phase 14: a restart=always container that keeps exiting is restarted with a
# growing backoff (workload/restart.go), and container diff shows why and how
# often:
#   - the container's exit code (3) and CRI reason are listed;
#   - the restart count grows (1, then 2): the agent recreates it after a 10s,
#     then a 20s backoff (timing itself is covered by the unit tests);
#   - while it waits, diff says when it is restarted next;
#   - what it printed before each exit is kept in a file on the node (stdout
#     and stderr, in the CRI log format), a restarted run continues that file,
#     and `container logs` returns it through the control plane;
#   - deleting it removes it, and its log directory.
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
	--command '["sh","-c","echo crashy-says-out; echo crashy-says-err >&2; exit 3"]'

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
echo "--- its output is in the node's log file, and container logs reads it ---"
# The agent's log root is logs/ beside its --data directory (/data here).
LOGDIR=/logs/crashy
node_log() { $DC exec -T workloadnode sh -c "cat $LOGDIR/0.log"; }
node_log | grep -qE '^[0-9T:.Z-]+ stdout F crashy-says-out$' || { node_log >&2; fail "stdout line not in $LOGDIR/0.log"; }
node_log | grep -qE '^[0-9T:.Z-]+ stderr F crashy-says-err$' || { node_log >&2; fail "stderr line not in $LOGDIR/0.log"; }
[ "$($DC exec -T workloadnode stat -c %a "$LOGDIR")" = 700 ] || fail "log directory is not 0700"
out=$(cli --resource container --op logs --name crashy)
echo "$out" | grep -qE ' stdout F crashy-says-out",?$' || { echo "$out" >&2; fail "container logs did not return the stdout line"; }
echo "$out" | grep -qE ' stderr F crashy-says-err",?$' || { echo "$out" >&2; fail "container logs did not return the stderr line"; }
echo "$out" | grep -E '"note": ' || { echo "$out" >&2; fail "container logs gave no note"; }
echo "--- restarted once, and waiting with a restart time ---"
wait_diff 'crashy: state=EXITED \(exit 3 [A-Za-z]*, restarts=1, restart in [0-9]+s\)' 20
echo "--- restarted twice ---"
wait_diff 'crashy: state=EXITED \(exit 3 [A-Za-z]*, restarts=2' 20
echo "--- each run continued the same log file ---"
n=$(cli --resource container --op logs --name crashy | grep -cE ' stdout F crashy-says-out",?$')
[ "$n" -ge 3 ] || fail "container logs shows $n runs' output, want 3 (the first and two restarts)"

must --resource container --op delete --name crashy
i=0
until ! cli --resource container --op diff | grep -q crashy; do
	i=$((i+1)); [ $i -gt 20 ] && fail "crashy never removed"
	sleep 3
done
$DC exec -T workloadnode sh -c "[ ! -e $LOGDIR ]" || fail "log directory $LOGDIR left after the delete"
echo "PASS: crash loop backed off with exit code and restart count reported, its output kept and read"
