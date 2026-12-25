#!/bin/sh
# Phase 29: a container with an identity of its own (identity_dir), in a real containerd.
#   container apply -> CP asks the agent for a key, signs it -> the agent writes the file ->
#   containerd mounts its directory -> a kscale client in the container connects with it.
#
# Checks:
#   - the container is created only with the certificate in it, and cannot write there;
#   - from inside, a client reads the container's own declaration and nothing else;
#   - after a restart of the agent there is another certificate: the running container
#     sees it, is not restarted, and connects with it, and the one before is refused;
#   - when the container is deleted, a copy of the certificate is refused, and the node
#     keeps no file of it.
#
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
WL=node1.workload.dp.system.kscale.local
CN=app.node1.workload.dp.system.container.kscale.local
FILE=client.container.boot
ONNODE=/run/kscale-workload-secrets/app.identity
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T workloadnode sh -c "$1"; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 40 cp workloadnode >&2; exit 1; }
# wait_for <seconds> <what> <command>
wait_for() {
	i=0
	until eval "$3"; do
		i=$((i+1)); [ $i -gt "$1" ] && fail "never: $2"
		sleep 1
	done
}
# self OP [ARG...]: the kscale client in the container, by way of the volume: the container
# runs what it finds in /out/ask and writes /out/answer.
self() {
	ex "rm -f /volumes/idout/answer; echo '$*' > /volumes/idout/ask.new; mv /volumes/idout/ask.new /volumes/idout/ask"
	wait_for 40 "an answer from the container to: $*" "ex 'test -e /volumes/idout/answer'"
	ex "cat /volumes/idout/answer"
}
# use DIR: a client on the node with the certificate in DIR.
use() { ex "timeout 20 cli --addr 10.5.0.2:9443 --data $1 --role container --resource container --op get --name app" 2>&1 || true; }
refused() { # DIR WHAT
	out=$(use "$1")
	if echo "$out" | grep -q '^ALLOWED'; then fail "$2 is accepted"; fi
	echo "$out" | grep -q 'the control plane refused' || { echo "$out" >&2; fail "$2: no refusal in the client's output"; }
}
seen() { ex "cat /volumes/idout/sum 2>/dev/null" | cut -d' ' -f1; }
have() { ex "sha256sum $ONNODE/$FILE 2>/dev/null" | cut -d' ' -f1; }

./build.sh
$DC --profile workload-cri --profile datapath down -v >/dev/null 2>&1 || true
$DC up --build -d cp popcache
$DC --profile workload-cri up --build -d workloadnode
wait_for 40 "the workload node joins" "cli --resource node --op list | grep -q '\"$WL\"'"

echo "=== a container with an identity ==="
ex "mkdir -p /volumes/idout && cp /usr/local/bin/cli /volumes/idout/cli"
must --resource container --op apply --name app --node workload/node1 --image docker.io/library/busybox:1.37 \
	--restart always --identity_dir /run/kscale --volumes '["idout:/out"]' \
	--command '["sh","-c","cat /proc/sys/kernel/random/uuid > /out/boot; ls /run/kscale > /out/first; touch /run/kscale/x 2>/out/touch; while :; do sha256sum /run/kscale/client.container.boot > /out/sum.new; mv /out/sum.new /out/sum; if [ -e /out/ask ]; then a=$(cat /out/ask); rm /out/ask; /out/cli --addr 10.5.0.2:9443 --data /run/kscale --role container $a > /out/answer.new 2>&1; mv /out/answer.new /out/answer; fi; sleep 1; done"]'
wait_for 90 "the container runs" "[ -n \"\$(seen)\" ]"
boot=$(ex "cat /volumes/idout/boot")
[ "$(ex 'cat /volumes/idout/first')" = "$FILE" ] || fail "the container started without its certificate"
ex "grep -qi 'read-only' /volumes/idout/touch" || fail "the container can write to its identity_dir"
[ "$(seen)" = "$(have)" ] || fail "the container sees another file than the node has"
cli --resource certificate --op list | grep -q "$CN" || fail "certificate list does not have $CN"

echo "=== what it may do, from inside ==="
out=$(self --resource container --op get --name app)
echo "$out" | grep -q '^ALLOWED' && echo "$out" | grep -q 'busybox' || { echo "$out" >&2; fail "it cannot read its own declaration"; }
out=$(self --resource container --op list)
echo "$out" | grep -q 'permission denied' || { echo "$out" >&2; fail "it can list containers"; }

echo "=== the agent restarts: another certificate in the running container ==="
first=$(have)
ex "cp -r $ONNODE /tmp/first"
ex "touch /run/e2e-agent-hold; pkill -9 -x workloadagent"
wait_for 20 "the agent is held" "$DC logs --no-log-prefix workloadnode 2>&1 | grep -q 'held until'"
ex "rm -f /run/e2e-agent-hold"
wait_for 90 "another certificate" "[ -n \"\$(have)\" ] && [ \"\$(have)\" != $first ]"
wait_for 10 "the container sees it" "[ \"\$(seen)\" = \"\$(have)\" ]"
out=$(self --resource container --op get --name app)
echo "$out" | grep -q '^ALLOWED' || { echo "$out" >&2; fail "it cannot connect with the new certificate"; }
refused /tmp/first "the replaced certificate"
[ "$(ex 'cat /volumes/idout/boot')" = "$boot" ] || fail "a new certificate restarted the container"

echo "=== deleted: the certificate is worth nothing ==="
ex "cp -r $ONNODE /tmp/copy"
use /tmp/copy | grep -q '^ALLOWED' || fail "the copy does not work before the delete, so its refusal would show nothing"
must --resource container --op delete --name app
if cli --resource certificate --op list | grep -q "$CN"; then fail "the certificate outlives the container"; fi
refused /tmp/copy "a deleted container's certificate"
wait_for 60 "the node removes the file" "ex '! test -e $ONNODE/$FILE'"
echo "PASS: phase 29"
