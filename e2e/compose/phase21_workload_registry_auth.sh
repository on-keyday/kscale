#!/bin/sh
# Phase 21: an image from a registry that wants a login (container image_pull_secret).
#   workload-secret (a docker config.json) -> CP reconcile -> workloadagent ->
#   CRI PullImage with an AuthConfig -> containerd -> registry:2 with htpasswd.
#
# Checks:
#   - without a secret the pull fails with 401, and container diff says so;
#   - with a secret that does not exist, or has no entry for the registry, the
#     reason names the secret;
#   - with a wrong password the pull fails, and once the value is corrected the
#     container starts;
#   - the password is in no output of container get / diff, workload-secret get, nor
#     in the log of the agent, the control plane or containerd;
#   - a new value of the secret does not restart the container;
#   - the secret cannot be deleted while the container names it.
#
# SYSTEM docker only; needs registry access (busybox, pause, registry:2).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
WL=node1.workload.dp.system.kscale.local
IMAGE=localhost:5000/private/busybox:1
PASSWORD=e2e-registry-password # as in docker-compose.yml
WRONG=e2e-wrong-password
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 40 workloadnode registry >&2; exit 1; }
# config <registry> <password>: what docker login writes.
config() { printf '{"auths":{"%s":{"auth":"%s"}}}' "$1" "$(printf 'puller:%s' "$2" | base64 | tr -d '\n')"; }

./build.sh
$DC --profile workload-cri --profile datapath --profile registry down -v >/dev/null 2>&1 || true
$DC up --build -d cp popcache
$DC --profile workload-cri --profile registry up --build -d workloadnode registry
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && fail "workload node never joined"
	sleep 3
done

echo "=== put an image into the registry (in ctr's own namespace: CRI does not see it) ==="
ex workloadnode "ctr images pull --platform linux/amd64 docker.io/library/busybox:1.37 >/dev/null &&
	ctr images convert --oci --platform linux/amd64 docker.io/library/busybox:1.37 $IMAGE >/dev/null &&
	ctr images push --plain-http --platform linux/amd64 --user puller:$PASSWORD $IMAGE >/dev/null" || fail "push"

app() { # app [more args]
	cli --resource container --op apply --name app --node workload/node1 --image $IMAGE --restart always \
		--volumes '["raout:/out"]' "$@" \
		--command '["sh","-c","cat /proc/sys/kernel/random/uuid > /out/boot; exec sleep 3600"]' >/dev/null
}
# wait_diff <regex>: until container diff has a line about app that matches.
wait_diff() {
	i=0
	until out=$(cli --resource container --op diff) && echo "$out" | grep -qE "app.*$1"; do
		i=$((i+1)); [ $i -gt 30 ] && { echo "$out" >&2; fail "container diff never said: $1"; }
		sleep 2
	done
	echo "$out" | grep -E "app.*$1"
}

echo "=== no secret: 401 ==="
app
wait_diff '(401|authorization failed|no basic auth)'
echo "=== a secret that does not exist ==="
app --image_pull_secret regcred
wait_diff 'workload_secret .*regcred.* does not exist'
echo "=== a login for another registry only ==="
cli --resource workload-secret --op apply --name regcred --value "$(config registry.example $PASSWORD)" >/dev/null
wait_diff 'no entry for the registry localhost:5000'
echo "=== a wrong password ==="
cli --resource workload-secret --op apply --name regcred --value "$(config localhost:5000 $WRONG)" >/dev/null
wait_diff '(401|authorization failed)'

echo "=== the right one: pulled ==="
if ex workloadnode "test -e /volumes/raout/boot"; then fail "app ran before it had a login"; fi
must --resource workload-secret --op apply --name regcred --value "$(config localhost:5000 $PASSWORD)"
i=0
until ex workloadnode "test -s /volumes/raout/boot"; do
	i=$((i+1)); [ $i -gt 20 ] && fail "app never started"
	sleep 1
done
boot=$(ex workloadnode "cat /volumes/raout/boot")
echo "app runs"

echo "=== no password in any output or log ==="
b64=$(printf 'puller:%s' "$PASSWORD" | base64 | tr -d '\n')
wb64=$(printf 'puller:%s' "$WRONG" | base64 | tr -d '\n')
{
	cli --resource container --op get --name app
	cli --resource container --op diff
	cli --resource workload-secret --op get --name regcred
	$DC logs cp workloadnode
	ex workloadnode "cat /var/log/containerd.log"
} > /tmp/phase21.out 2>&1
grep -q '"image_pull_secret": *"regcred"' /tmp/phase21.out || fail "container get does not name the secret"
grep -q 'image pull failed' /tmp/phase21.out || fail "the agent's log is not in what is searched"
for v in "$PASSWORD" "$WRONG" "$b64" "$wb64"; do
	if grep -F -- "$v" /tmp/phase21.out >&2; then fail "a password or login was shown"; fi
done
rm -f /tmp/phase21.out

echo "=== another value: the container is not restarted ==="
must --resource workload-secret --op apply --name regcred --value "$(config localhost:5000 $WRONG)"
sleep 12 # two converges
[ "$(ex workloadnode 'cat /volumes/raout/boot')" = "$boot" ] || fail "a new registry password restarted the container"
out=$(cli --resource workload-secret --op delete --name regcred)
echo "$out" | grep -q 'referenced by container app' || { echo "$out" >&2; fail "deleting a referenced secret was not refused"; }
must --resource container --op delete --name app
must --resource workload-secret --op delete --name regcred
echo "PASS: phase 21"
