#!/bin/sh
# Phase 22: the workload agent removes unused images from a real containerd while the disk
# is nearly full (workload/imagegc.go). The thresholds are set so low that it always is.
#   - the image a container was updated away from goes;
#   - the images of the declared container and of its sandbox stay, and so does one that
#     was not pulled through CRI and has no registry digest;
#   - the container keeps running, and going back to the removed image pulls it again.
#
# Same footprint as phase 5. SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
export E2E_WORKLOAD_FLAGS="--image-gc-interval 3s --image-gc-high-percent 2 --image-gc-low-percent 1 --image-gc-min-unused 6s"
DC="docker compose -p kscale"
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
fail() { echo "FAIL: $*" >&2; images >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
images() { $DC exec -T workloadnode ctr -n k8s.io images ls -q; }
has() { images | grep -q "$1"; }
wait_for() { # <what> <command...>
	what=$1; shift; i=0
	until "$@"; do i=$((i+1)); [ $i -gt 40 ] && fail "never: $what"; sleep 3; done
}
OLD=docker.io/library/busybox:1.36 NEW=docker.io/library/busybox:1.37 HAND=docker.io/library/busybox:1.35
apply() {
	must --resource container --op apply --name web --node workload/node1 --image "$1" --restart always --command '["sleep","100000"]'
}
runs() { cli --resource container --op get --name web | grep -q '@sha256' && [ -z "$(cli --resource container --op diff | grep web)" ] && has "$1"; }
gone() { ! has "$1"; }

# Images an earlier phase left would be removed and counted too.
$DC --profile datapath --profile workload-cri down -v --remove-orphans >/dev/null 2>&1 || true
sh ./phase3_dummy.sh
echo "=== start workload node ==="
$DC --profile workload-cri up --build -d workloadnode
joined() { cli --resource node --op list | grep -q "\"$WL\""; }
wait_for "workload node joined" joined

echo "=== an image that did not come through CRI ==="
$DC exec -T workloadnode ctr -n k8s.io images pull "$HAND" >/dev/null || fail "ctr pull"

echo "=== $OLD runs, for longer than the minimum unused time ==="
apply "$OLD"
wait_for "$OLD runs" runs "$OLD"
sleep 15
has "$OLD" || fail "the image of a running container was removed"

echo "=== update to $NEW: $OLD goes ==="
apply "$NEW"
wait_for "$NEW runs" runs "$NEW"
wait_for "$OLD removed" gone "$OLD"
sleep 10
images
runs "$NEW" || fail "the container does not run any more"
has "$NEW" || fail "the declared image was removed"
has "$HAND" || fail "the image without a registry digest was removed"
has pause || fail "the sandbox image was removed"
[ "$(images | grep -c busybox@)" = 1 ] || fail "want the registry digest of $NEW only"
scrape=$(cli --resource stats --op scrape-metrics --common_name "$WL" | grep ksdk_workload_image_) || fail "no image metrics"
echo "$scrape"
echo "$scrape" | grep -qE '^[^#]*gc_removed_total(\{[^}]*\})? 1[^0-9]*$' || fail "gc_removed_total is not 1"
echo "$scrape" | grep -qE '^[^#]*gc_ok(\{[^}]*\})? 1[^0-9]*$' || fail "gc_ok is not 1"

echo "=== back to $OLD: pulled again ==="
apply "$OLD"
wait_for "$OLD runs again" runs "$OLD"
must --resource container --op delete --name web
echo "PASS: the unused image was removed; the declared, the sandbox's and the hand-made one stayed"
