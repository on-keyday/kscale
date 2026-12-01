#!/bin/sh
# Phase 11: container capabilities, env_files and stop_timeout end to end.
#   container apply -> CP reconcile -> workloadagent -> CRI (add_capabilities,
#   envs read from a volume file, StopContainer timeout) -> containerd.
#
# Checks:
#   - a capability outside the allowlist is refused at apply;
#   - IPC_LOCK reaches the container's effective set (not in containerd's default
#     set, so its presence is the field's doing);
#   - an env_files entry injects the file's content, and the declaration (container
#     get) holds only the reference, not the secret;
#   - deleting the container sends SIGTERM and waits (stop_timeout), so the
#     container's TERM trap runs (a zero timeout kills it before the trap can).
#
#   ./phase11_workload_security.sh [runc|youki]     (default runc)
#
# Same footprint as phase 8: cp + popcache + the workload node. SYSTEM docker
# only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
export E2E_OCI_RUNTIME="${1:-runc}"
DC="docker compose -p kscale"
WL=node1.workload.dp.system.kscale.local
SECRET=s3cret-$$
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }

./build.sh
$DC --profile workload-cri --profile datapath down -v >/dev/null 2>&1 || true
$DC up --build -d cp popcache
echo "=== start workload node (OCI runtime: $E2E_OCI_RUNTIME) ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && fail "workload node never joined"
	sleep 3
done

echo "=== capability outside the allowlist: must be refused ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --capabilities '["SYS_ADMIN"]')
echo "$out" | grep -q 'not allowed' || { echo "$out" >&2; fail "SYS_ADMIN was not refused"; }
echo "refused as expected"

echo "=== secret file in a volume (volumes live at /volumes on the e2e node) ==="
ex workloadnode "mkdir -p /volumes/sec && printf '%s\n' '$SECRET' > /volumes/sec/key && chmod 600 /volumes/sec/key"

echo "=== container with IPC_LOCK, an env file and a 20s stop grace ==="
# The container records whether IPC_LOCK (bit 14) is effective and what SECRET it
# got, then waits; its TERM trap leaves a marker so the grace is observable.
must --resource container --op apply --name sec-sim --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always \
	--capabilities '["IPC_LOCK"]' --env_files '["SECRET=sec/key"]' --stop_timeout 20 \
	--volumes '["secout:/out"]' \
	--command '["sh","-c","rm -f /out/term; c=$(sed -n \"s/^CapEff:[[:space:]]*//p\" /proc/self/status); if [ $(( 0x$c & 0x4000 )) -ne 0 ]; then l=yes; else l=no; fi; echo \"ipc_lock=$l secret=$SECRET\" > /out/result; trap \"echo term > /out/term; exit 0\" TERM; while true; do sleep 1; done"]'

i=0
until ex workloadnode "test -s /volumes/secout/result"; do
	i=$((i+1)); [ $i -gt 40 ] && fail "sec-sim never wrote its result"
	sleep 3
done
result=$(ex workloadnode "cat /volumes/secout/result")
echo "in-container: $result"
[ "$result" = "ipc_lock=yes secret=$SECRET" ] || fail "capability/env file not applied (got: $result)"

get_out=$(cli --resource container --op get --name sec-sim)
echo "$get_out" | grep -q 'sec/key' || fail "container get does not show the env file reference"
if echo "$get_out" | grep -q "$SECRET"; then fail "the secret value leaked into the declaration"; fi
echo "declaration holds the reference only"

echo "=== delete: SIGTERM with grace, so the trap runs ==="
must --resource container --op delete --name sec-sim
i=0
until ex workloadnode "test -s /volumes/secout/term"; do
	i=$((i+1)); [ $i -gt 15 ] && fail "the TERM trap never ran (container killed without grace?)"
	sleep 2
done
echo "trap ran: $(ex workloadnode 'cat /volumes/secout/term')"

echo "=== result ==="
echo "PASS: capabilities (allowlist + IPC_LOCK effective), env_files (injected, not declared), stop grace (TERM trap ran) under $E2E_OCI_RUNTIME"
