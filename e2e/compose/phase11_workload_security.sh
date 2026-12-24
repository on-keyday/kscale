#!/bin/sh
# Phase 11: container capabilities, env_files, stop_timeout and CPU / memory /
# process limits end to end.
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
#     container's TERM trap runs (a zero timeout kills it before the trap can);
#   - a memory limit below the floor is refused at apply;
#   - cpu_limit_millicores / memory_limit_bytes reach the container's own cgroup
#     (cpu.max, memory.max, and memory.swap.max 0 where the node has the file; the
#     youki here, 0.6.0, is one that leaves it at max if memory+swap is the limit);
#   - changing a limit is applied in place: the same process keeps running and
#     sees the new memory.max; lifting the limits sets memory.max back to "max"; its
#     oom_score_adj stays 1000;
#   - a pids_limit below the floor is refused at apply; one of 64 stops a container
#     that starts 300 processes at 64, while the node still starts its own; the refused
#     ones are in the node's /metrics; raised and lifted in place;
#   - container diff is clean while the declared limits are in force;
#   - what a container uses is in the node's /metrics, read through the control
#     plane: a working set above 0 and within the declared limit, CPU time, the
#     throttling of a busy loop, and the OOM kill of a child process that leaves
#     the container running; no series is left once the container is deleted;
#   - a workload_secret reaches a secret_env container as its env var, while
#     workload-secret get/list and container get never show the value; updating
#     the value recreates the container with the new one; an apply without a
#     value keeps it; deleting a secret a container references is refused.
#   - a container runs under the runtime's seccomp profile by default (Seccomp: 2
#     in /proc/self/status), and one declared unconfined does not; changing the
#     mode recreates the container; an unknown mode is refused at apply.
#   - an apparmor_profile that is not a kscale- name is refused at apply; one that the
#     node does not have is refused there with the reason, on a host with AppArmor or
#     without, and the container that runs stays if the agent can tell.
#   - a workload_secret reaches a secret_files container as a read-only file; its
#     value is not in containerd's database on the node, where a secret_env value
#     is; updating it recreates the container; deleting the container removes
#     the file.
#   - root in a container with user_namespace pod is an unprivileged uid of the
#     node, and still reads its secret file and writes its volume (as uid 0);
#     without the field it is the node's uid 0. Under youki, which has no ID-mapped
#     mounts, the agent takes the node's runc for it.
#   - a container with run_as 1000 is uid and gid 1000, has no_new_privs, and writes to
#     its new volume; with readonly_rootfs even root cannot write to /; a user
#     name is refused at apply.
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

echo "=== memory limit below the floor: must be refused ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --memory_limit_bytes 1048576)
echo "$out" | grep -q 'floor' || { echo "$out" >&2; fail "a 1 MiB memory limit was not refused"; }
echo "refused as expected"

# lim-sim writes a token once (a recreated container writes a new one), then
# its own cgroup's limits every second: "<memory.max> <cpu.max> <memory.swap.max|na>".
LIM_CMD='["sh","-c","cat /proc/sys/kernel/random/uuid > /out/boot; while true; do s=$(cat /sys/fs/cgroup/memory.swap.max 2>/dev/null || echo na); echo \"$(cat /sys/fs/cgroup/memory.max) $(cat /sys/fs/cgroup/cpu.max) $s\" > /out/lim.tmp; cat /proc/self/oom_score_adj > /out/score.tmp; mv /out/score.tmp /out/score; mv /out/lim.tmp /out/lim; sleep 1; done"]'
lim_apply() {
	must --resource container --op apply --name lim-sim --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always \
		--volumes '["limout:/out"]' --command "$LIM_CMD" "$@"
}
# wait_lim <grep -E pattern>: until the in-container report matches.
wait_lim() {
	i=0
	until ex workloadnode "grep -qE '$1' /volumes/limout/lim 2>/dev/null"; do
		i=$((i+1)); [ $i -gt 40 ] && fail "cgroup limits never became /$1/ (last: $(ex workloadnode 'cat /volumes/limout/lim' 2>&1))"
		sleep 3
	done
	echo "in-container: $(ex workloadnode 'cat /volumes/limout/lim')"
}

echo "=== container with cpu 500m and a 64 MiB memory limit ==="
lim_apply --cpu_limit_millicores 500 --memory_limit_bytes 67108864
wait_lim '^67108864 50000 100000 (0|na)$'
boot=$(ex workloadnode "cat /volumes/limout/boot")
diff_out=$(cli --resource container --op diff)
echo "$diff_out" | grep -q '^ALLOWED' || { echo "$diff_out" >&2; fail "container diff did not run"; }
if echo "$diff_out" | grep -qE 'lim-sim|ERROR'; then echo "$diff_out" >&2; fail "diff reports lim-sim (or an error) while its limits are in force"; fi
echo "diff clean"

echo "=== raise memory to 128 MiB: in place, same process ==="
lim_apply --cpu_limit_millicores 500 --memory_limit_bytes 134217728
wait_lim '^134217728 50000 100000 (0|na)$'
[ "$(ex workloadnode 'cat /volumes/limout/boot')" = "$boot" ] || fail "raising the memory limit recreated the container"

echo "=== lift both limits: memory.max back to max, same process ==="
lim_apply
wait_lim '^max max '
[ "$(ex workloadnode 'cat /volumes/limout/boot')" = "$boot" ] || fail "lifting the limits recreated the container"
[ "$(ex workloadnode 'cat /volumes/limout/score')" = 1000 ] || fail "oom_score_adj is not 1000 after the limits changed in place"
must --resource container --op delete --name lim-sim

echo "=== pids_limit: refused below the floor ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --pids_limit 10)
echo "$out" | grep -q 'pids_limit 10: want 64' || { echo "$out" >&2; fail "a pids_limit of 10 was not refused"; }
echo "refused as expected"

# pid-sim starts 300 processes, from a child shell that ends at the first fork that
# fails, and reports with builtins only: "<boot token> <pids.max> <pids.current> <refused>".
PID_CMD='["sh","-c","read -r boot < /proc/sys/kernel/random/uuid; mkfifo /tick; exec 3<>/tick; { i=0; while [ $i -lt 300 ]; do i=$((i+1)); sleep 3600 & done; } & while :; do read -r max < /sys/fs/cgroup/pids.max; read -r cur < /sys/fs/cgroup/pids.current; read -r _ hits < /sys/fs/cgroup/pids.events; echo $boot $max $cur $hits > /out/pids; read -r -t 1 _ <&3; done"]'
pid_apply() {
	must --resource container --op apply --name pid-sim --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always \
		--volumes '["pidout:/out"]' --command "$PID_CMD" "$@"
}
# wait_pids <grep -E pattern of what follows the boot token>
wait_pids() {
	i=0
	until pid_line=$(ex workloadnode "grep -E '^[^ ]+ $1\$' /volumes/pidout/pids 2>/dev/null"); do
		i=$((i+1)); [ $i -gt 40 ] && fail "pid-sim never reported /$1/ (last: $(ex workloadnode 'cat /volumes/pidout/pids' 2>&1))"
		sleep 3
	done
	echo "in-container: $pid_line"
}
echo "=== pids_limit 64: 300 processes stop at it ==="
pid_apply --pids_limit 64
wait_pids '64 (6[0-4]|[1-5]?[0-9]) [1-9][0-9]*'
ex workloadnode true || fail "the node cannot start a process"
boot=${pid_line%% *}
diff_out=$(cli --resource container --op diff)
echo "$diff_out" | grep -q '^ALLOWED' || { echo "$diff_out" >&2; fail "container diff did not run"; }
if echo "$diff_out" | grep -qE 'pid-sim|ERROR'; then echo "$diff_out" >&2; fail "diff reports pid-sim (or an error) while its limit is in force"; fi
i=0
until cli --resource stats --op scrape-metrics --common_name "$WL" | grep -qE 'ksdk_workload_container_pids_limit_hits_total\{[^}]*pid-sim[^}]*\} [1-9]'; do
	i=$((i+1)); [ $i -gt 20 ] && fail "the refused processes of pid-sim are not in /metrics"
	sleep 3
done
echo "=== pids_limit: raised, then lifted, in place ==="
pid_apply --pids_limit 128
wait_pids '128 [0-9]+ [0-9]+'
pid_apply
wait_pids '4194304 [0-9]+ [0-9]+'
[ "${pid_line%% *}" = "$boot" ] || fail "changing pids_limit recreated the container"
must --resource container --op delete --name pid-sim

echo "=== usage: a busy loop at 100m, and a child that outgrows 64 MiB ==="
must --resource container --op apply --name use-sim --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always \
	--cpu_limit_millicores 100 --memory_limit_bytes 67108864 --volumes '["useout:/out"]' \
	--command '["sh","-c","cat /proc/sys/kernel/random/uuid >> /out/boot; tail /dev/zero; echo $? > /out/child; while true; do :; done"]'
use_scrape() {
	scrape=$(cli --resource stats --op scrape-metrics --common_name "$WL")
	echo "$scrape" | grep -q ksdk_memory_total_bytes || { echo "$scrape" | head -5 >&2; fail "scrape-metrics returned no metrics"; }
	use=$(echo "$scrape" | grep -oE 'ksdk_workload_container_[a-z_]+\{[^}]*container=.{1,2}use-sim[^}]*\} [0-9.e+-]+' || true)
}
# use_value <metric> [part]: its value, in full digits; nothing if there is none.
use_value() { echo "$use" | grep "^ksdk_workload_container_$1{.*${2:+part=.*$2}" | awk '{printf "%.6f", $NF}'; }
above0() { [ -n "$1" ] && awk "BEGIN{exit !($1 > 0)}"; }
i=0
while :; do
	use_scrape
	above0 "$(use_value oom_kills_total)" && above0 "$(use_value cpu_throttled_seconds_total)" && break
	i=$((i+1)); [ $i -gt 40 ] && { echo "$use" >&2; fail "no OOM kill or throttling of use-sim in /metrics"; }
	sleep 3
done
echo "$use"
ws=$(use_value memory_working_set_bytes)
above0 "$ws" && awk "BEGIN{exit !($ws <= 67108864)}" || fail "working set not within (0, 64 MiB]: $ws"
above0 "$(use_value cpu_usage_seconds_total)" || fail "no CPU time"
[ "$(use_value memory_limit_bytes) $(use_value cpu_limit_cores)" = "67108864.000000 0.100000" ] || fail "limits not reported"
for part in usage limits events; do
	[ "$(use_value usage_measured $part)" = 1.000000 ] || fail "$part not measured"
done
[ "$(ex workloadnode 'cat /volumes/useout/child; wc -l < /volumes/useout/boot' | tr '\n' ' ')" = "137 1 " ] || fail "the OOM kill was not of a child in a container that kept running"
must --resource container --op delete --name use-sim
i=0
while use_scrape; [ -n "$use" ]; do
	i=$((i+1)); [ $i -gt 15 ] && fail "use-sim is deleted but still in /metrics"
	sleep 3
done
# Not because nothing could be measured.
echo "$scrape" | grep -qE 'ksdk_workload_container_usage_sampled\{[^}]*\} 1' || fail "the runtime's containers were not listed for /metrics"
echo "gone from /metrics after the delete"

echo "=== workload_secret: value by name, not in any listing, rotation recreates ==="
SV1=wsv1-$$
SV2=wsv2-$$
out=$(cli --resource workload-secret --op apply --name api --value "$SV1")
echo "$out" | grep -q '^ALLOWED' || { echo "$out" >&2; fail "workload-secret apply failed"; }
if echo "$out" | grep -q "$SV1"; then fail "workload-secret apply echoed the value"; fi
# ws-sim writes "<boot token> <API_KEY>" once (a recreated container writes a new
# token), then a heartbeat every second.
must --resource container --op apply --name ws-sim --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always \
	--secret_env '["API_KEY=api"]' --volumes '["wsout:/out"]' \
	--command '["sh","-c","echo \"$(cat /proc/sys/kernel/random/uuid) $API_KEY\" > /out/result; while true; do date +%s%N > /out/beat; sleep 1; done"]'
# wait_ws <value>: until the container reports it.
wait_ws() {
	i=0
	until ex workloadnode "grep -q ' $1\$' /volumes/wsout/result 2>/dev/null"; do
		i=$((i+1)); [ $i -gt 40 ] && fail "ws-sim never saw API_KEY=$1 (last: $(ex workloadnode 'cat /volumes/wsout/result' 2>&1))"
		sleep 3
	done
	echo "in-container: $(ex workloadnode 'cat /volumes/wsout/result')"
}
wait_ws "$SV1"
boot=$(ex workloadnode "cut -d' ' -f1 /volumes/wsout/result")
for q in "--resource workload-secret --op get --name api" "--resource workload-secret --op list" "--resource container --op get --name ws-sim"; do
	out=$(cli $q)
	echo "$out" | grep -q '^ALLOWED' || { echo "$out" >&2; fail "$q failed"; }
	if echo "$out" | grep -q "$SV1"; then echo "$out" >&2; fail "$q shows the secret value"; fi
done
cli --resource container --op get --name ws-sim | grep -q 'API_KEY=api' || fail "container get does not show the secret reference"
cli --resource workload-secret --op get --name api | grep -qE '"version": *1,' || fail "workload-secret get does not show version 1"
echo "value in the container only; listings show name and version"

# The runtime's database holds the environment of every container it knows.
in_meta() { # busybox grep stops at a line's first NUL
	ex workloadnode "tr '\\000' '\\n' < /var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db | grep -qF '$1'"
}
in_meta "$SV1" || fail "the secret_env value is not in containerd's database: the check of secret_files below would prove nothing"

echo "=== same value again: no recreate; new value: recreated with it ==="
must --resource workload-secret --op apply --name api --value "$SV1"
sleep 6
[ "$(ex workloadnode "cut -d' ' -f1 /volumes/wsout/result")" = "$boot" ] || fail "re-applying the same value recreated the container"
must --resource workload-secret --op apply --name api --value "$SV2"
wait_ws "$SV2"
boot2=$(ex workloadnode "cut -d' ' -f1 /volumes/wsout/result")
[ "$boot2" != "$boot" ] || fail "the new value arrived without a recreate"
cli --resource workload-secret --op get --name api | grep -qE '"version": *2,' || fail "workload-secret get does not show version 2"

echo "=== apply without a value keeps it (a re-applied --dump) ==="
must --resource workload-secret --op apply --name api
sleep 6
[ "$(ex workloadnode "cut -d' ' -f1 /volumes/wsout/result")" = "$boot2" ] || fail "an apply without a value recreated the container"
cli --resource workload-secret --op get --name api | grep -qE '"version": *2,' || fail "an apply without a value changed the version"

echo "=== delete while referenced: refused, the container keeps running ==="
out=$(cli --resource workload-secret --op delete --name api)
echo "$out" | grep -q 'referenced by container ws-sim' || { echo "$out" >&2; fail "deleting a referenced secret was not refused"; }
b1=$(ex workloadnode "cat /volumes/wsout/beat")
sleep 3
b2=$(ex workloadnode "cat /volumes/wsout/beat")
[ "$b1" != "$b2" ] || fail "ws-sim stopped after the refused delete"
must --resource container --op delete --name ws-sim
must --resource workload-secret --op delete --name api

echo "=== secret_files: a read-only file, not in containerd's database ==="
FV1=wsf1-$$
FV2=wsf2-$$
must --resource workload-secret --op apply --name keyfile --value "$FV1"
must --resource container --op apply --name sf-sim --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always \
	--secret_files '["/etc/app/key=keyfile"]' --volumes '["sfout:/out"]' \
	--command '["sh","-c","w=ro; { echo x > /etc/app/key; } 2>/dev/null && w=rw; echo \"$(cat /etc/app/key) $w\" > /out/seen; exec sleep 3600"]'
wait_sf() {
	i=0
	until [ "$(ex workloadnode 'cat /volumes/sfout/seen 2>/dev/null')" = "$1 ro" ]; do
		i=$((i+1)); [ $i -gt 40 ] && fail "sf-sim never saw $1 in a read-only file (last: $(ex workloadnode 'cat /volumes/sfout/seen' 2>&1))"
		sleep 3
	done
	echo "in-container: $1, read-only"
	if in_meta "$1"; then fail "containerd's database holds the secret_files value"; fi
}
wait_sf "$FV1"
must --resource workload-secret --op apply --name keyfile --value "$FV2"
wait_sf "$FV2"
must --resource container --op delete --name sf-sim
[ "$(ex workloadnode 'ls /run/kscale-workload-secrets | wc -l; cat /proc/mounts | grep -c " /run/kscale-workload-secrets tmpfs "' | tr '\n' ' ')" = "0 1 " ] || fail "secret files left after the container was deleted"
must --resource workload-secret --op delete --name keyfile

echo "=== seccomp: unknown mode refused at apply ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --seccomp none)
echo "$out" | grep -q 'want runtime-default' || { echo "$out" >&2; fail "seccomp none was not refused"; }
echo "refused as expected"

# seccomp_apply <mode>; wait_seccomp <mode the container must have> <Seccomp: value>
seccomp_apply() {
	must --resource container --op apply --name scmp-sim --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --volumes '["scmpout:/out"]' "$@" \
		--command '["sh","-c","sed -n \"s/^Seccomp:[[:space:]]*//p\" /proc/self/status > /out/seccomp; exec sleep 3600"]'
}
wait_seccomp() {
	i=0
	until [ "$(ex workloadnode 'cat /volumes/scmpout/seccomp 2>/dev/null')" = "$2" ]; do
		i=$((i+1)); [ $i -gt 40 ] && fail "scmp-sim ($1) never reported Seccomp: $2 (last: $(ex workloadnode 'cat /volumes/scmpout/seccomp' 2>&1))"
		sleep 3
	done
	echo "in-container ($1): Seccomp: $2"
}
echo "=== seccomp: filtered by default ==="
seccomp_apply
wait_seccomp default 2
echo "=== seccomp: unconfined, by declaration ==="
ex workloadnode "rm -f /volumes/scmpout/seccomp"
seccomp_apply --seccomp unconfined
wait_seccomp unconfined 0
echo "=== seccomp: runtime-default declared: recreated ==="
ex workloadnode "rm -f /volumes/scmpout/seccomp"
seccomp_apply --seccomp runtime-default
wait_seccomp runtime-default 2
must --resource container --op delete --name scmp-sim

echo "=== apparmor_profile: another name than kscale-... refused at apply ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --apparmor_profile unconfined)
echo "$out" | grep -q 'matching ^kscale-' || { echo "$out" >&2; fail "apparmor_profile unconfined was not refused"; }
echo "refused as expected"
echo "=== apparmor_profile: none declared, runs as ever ==="
aa_apply() {
	cli --resource container --op apply --name aa-sim --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --volumes '["aaout:/out"]' \
		--command '["sh","-c","cat /proc/sys/kernel/random/uuid > /out/boot; exec sleep 3600"]' "$@"
}
out=$(aa_apply)
echo "$out" | grep -q '^ALLOWED' || { echo "$out" >&2; fail "apply without apparmor_profile failed"; }
i=0
while boot=$(ex workloadnode 'cat /volumes/aaout/boot 2>/dev/null' || true); [ -z "$boot" ]; do
	i=$((i+1)); [ $i -gt 40 ] && fail "aa-sim did not start"
	sleep 3
done
echo "=== apparmor_profile: one the node does not have is refused, with the reason ==="
# Which reason depends on the host's kernel. Where the agent can tell, the container that
# runs stays; else containerd refuses the new one.
out=$(aa_apply --apparmor_profile kscale-e2e-absent)
echo "$out"
echo "$out" | grep -qE 'kscale-e2e-absent.*(runs without AppArmor|not loaded)|apparmor profile not found kscale-e2e-absent|apparmor is not supported' \
	|| fail "apply did not say why the profile cannot be used"
sleep 15 # a few 5s converges
diff_out=$(cli --resource container --op diff)
echo "$diff_out"
if echo "$diff_out" | grep -q 'aa-sim: .*Container/ApparmorProfileFailed: .*kscale-e2e-absent'; then
	[ "$(ex workloadnode 'cat /volumes/aaout/boot; pgrep -f "^sleep 3600" | wc -l' | tr '\n' ' ')" = "$boot 1 " ] || fail "the container that ran did not stay"
	echo "the container that ran stayed"
else
	echo "$diff_out" | grep -q 'aa-sim: .*Container/CreateFailed: .*apparmor' || fail "container diff does not say why aa-sim is not as declared"
fi
must --resource container --op delete --name aa-sim

echo "=== user_namespace: refused with a capability ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --user_namespace pod --capabilities '["IPC_LOCK"]')
echo "$out" | grep -q 'have no effect' || { echo "$out" >&2; fail "user_namespace pod with IPC_LOCK was not refused"; }
echo "refused as expected"

# userns_apply [args]; wait_userns <what> <"<base> <secret>" the container must report>
must --resource workload-secret --op apply --name nskey --value "nsv-$$"
ex workloadnode "chmod 0700 /volumes"
userns_apply() {
	must --resource container --op apply --name ns-sim --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --volumes '["nsout:/out"]' \
		--secret_files '["/etc/app/key=nskey"]' "$@" \
		--command '["sh","-c","echo $(awk \"{print \\$2}\" /proc/self/uid_map) $(cat /etc/app/key) > /out/seen; exec sleep 3600"]'
}
wait_userns() {
	i=0
	until [ "$(ex workloadnode 'cat /volumes/nsout/seen 2>/dev/null')" = "$2" ]; do
		i=$((i+1)); [ $i -gt 40 ] && fail "ns-sim ($1) never reported $2 (last: $(ex workloadnode 'cat /volumes/nsout/seen' 2>&1))"
		sleep 3
	done
	echo "in-container ($1): uid 0 is the node's ${2%% *}"
}
echo "=== user_namespace: the node's by default ==="
userns_apply
wait_userns default "0 nsv-$$"
echo "=== user_namespace: its own ==="
ex workloadnode "rm -f /volumes/nsout/seen"
userns_apply --user_namespace pod
wait_userns pod "1879048192 nsv-$$"
[ "$(ex workloadnode 'stat -c %u /volumes/nsout/seen')" = 0 ] || fail "a file it wrote to the volume is not uid 0's"
ex workloadnode 'for p in $(pgrep -f "^sleep 3600"); do stat -c %u /proc/$p; done' | grep -qx 1879048192 || fail "no process of ns-sim runs as uid 1879048192 on the node"
ex workloadnode 'for p in $(pgrep -f "^sleep 3600"); do echo $(stat -c %u /proc/$p) $(cat /proc/$p/oom_score_adj); done' | grep -qx '1879048192 1000' || fail "ns-sim in its own user namespace does not have oom_score_adj 1000"
must --resource container --op delete --name ns-sim
must --resource workload-secret --op delete --name nskey

echo "=== run_as: a name is refused at apply ==="
out=$(cli --resource container --op apply --name bad --node workload/node1 \
	--image docker.io/library/busybox:1.37 --run_as app)
echo "$out" | grep -q 'want uid or uid:gid' || { echo "$out" >&2; fail "run_as app was not refused"; }
echo "refused as expected"

# runas_apply <volume> [args]; wait_runas <volume> <"<uid>:<gid> <can write to /> <NoNewPrivs>" the container must report>
runas_apply() {
	vol=$1; shift
	must --resource container --op apply --name ra-sim --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --volumes "[\"$vol:/out\"]" "$@" \
		--command '["sh","-c","w=rw; touch /probe 2>/dev/null || w=ro; echo $(id -u):$(id -g) $w $(sed -n \"s/^NoNewPrivs:[[:space:]]*//p\" /proc/self/status) > /out/seen; exec sleep 3600"]'
}
wait_runas() {
	i=0
	until [ "$(ex workloadnode "cat /volumes/$1/seen 2>/dev/null")" = "$2" ]; do
		i=$((i+1)); [ $i -gt 40 ] && fail "ra-sim never reported $2 (last: $(ex workloadnode "cat /volumes/$1/seen" 2>&1))"
		sleep 3
	done
	echo "in-container: $2"
}
echo "=== run_as 1000: writes to its new volume ==="
runas_apply raout --run_as 1000
wait_runas raout "1000:1000 ro 1"
[ "$(ex workloadnode 'stat -c %u:%g /volumes/raout/seen')" = 1000:1000 ] || fail "a file it wrote to the volume is not 1000:1000's"
echo "=== readonly_rootfs, as root ==="
runas_apply rorout --readonly_rootfs true
wait_runas rorout "0:0 ro 0"
must --resource container --op delete --name ra-sim

echo "=== result ==="
echo "PASS: capabilities (allowlist + IPC_LOCK effective), env_files (injected, not declared), stop grace (TERM trap ran), CPU / memory limits (in cgroup, resized and lifted in place, oom_score_adj 1000 throughout), pids_limit (300 processes stop at 64, raised and lifted in place), usage (working set, CPU, throttling, a child's OOM kill in /metrics), workload_secret (by name, write-only, rotation recreates, referenced delete refused; as a file, not in the database of the runtime), seccomp (filtered by default, unconfined by declaration), apparmor_profile (kscale- names only; one the node does not have refused there), user_namespace (root is an unprivileged uid of the node, by declaration), run_as (uid, no_new_privs, a volume it can write to), readonly_rootfs under $E2E_OCI_RUNTIME"
