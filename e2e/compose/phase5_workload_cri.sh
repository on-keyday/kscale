#!/bin/sh
# Phase 5: VIP -> a REAL CRI workload container over plain TCP. Like phase 4, but the
# listener is created by kscale itself: `container apply` -> CP reconcile ->
# workloadagent -> containerd (CRI) -> runc, as a NamespaceMode_NODE (host network)
# sandbox. The workload node shares popcache's netns (the s1/s2 co-location), so the
# container sits behind the same VIP-on-lo that l4lb IPIP-forwards to.
#
# Needs registry access: the engine pulls busybox from docker.io when absent (in the
# background; the container starts on the converge its completion kicks) and
# containerd pulls its pause image for the sandbox. SYSTEM docker only.
#
# Also: a container that writes 64 MiB to its root filesystem and 8 MiB to a volume is
# over its disk_limit_bytes in container diff, runs on, and is within a raised one. With
# disk_limit_action stop one that goes on writing is stopped, until its volume is emptied or,
# for its root filesystem, until it is applied again, also after the agent was killed. And
# files of deleted volumes: an agent that starts goes on with them.
set -e
export E2E_WORKLOAD_FLAGS="${E2E_WORKLOAD_FLAGS:-} --disk-interval 5s"
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }

sh ./phase3_dummy.sh
echo "=== start workload node (containerd + workloadagent in popcache netns) ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
echo "workload node joined: $WL"

echo "=== node list has the versions that containerd and runc report themselves ==="
want="containerd $(ex workloadnode 'containerd --version' | awk '{print $3}')"
want_runc="runc $(ex workloadnode 'runc --version' | awk 'NR==1{print $3}')"
i=0
until out=$(cli --resource node --op get --common_name $WL) && echo "$out" | grep -qF "\"$want\"" && echo "$out" | grep -qF "\"$want_runc\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "FAIL: node get has no $want, $want_runc" >&2; echo "$out" >&2; $DC logs workloadnode 2>&1 | grep -i runtime >&2; exit 1; }
	sleep 3
done
echo "ok: $want, $want_runc"
# youki does not tell its version, which must not look like there is only runc.
echo "$out" | grep -qF 'OCI runtime unknown (handler youki)' || { echo "FAIL: the youki handler is not in node get" >&2; echo "$out" >&2; exit 1; }
out=$(cli --resource stats --op get --common_name $WL)
echo "$out" | grep -qF '/usr/local/bin/youki does not tell its version' || { echo "FAIL: stats get does not say why" >&2; echo "$out" >&2; exit 1; }
if echo "$out" | grep -q '"RuntimeReady: \|"NetworkReady: '; then echo "FAIL: a runtime that is ready is reported as not" >&2; echo "$out" >&2; exit 1; fi

echo "=== container apply with a raw hostPath mount: must be refused ==="
out=$(cli --resource container --op apply --name evil --node workload/node1 \
	--image docker.io/library/busybox:1.37 --mounts '["/:/host"]')
# A handler error prints as "DENIED (...): <err>" (the CLI does not tell it from a policy denial).
echo "$out" | grep -q 'hostPath mounts are not allowed' \
	|| { echo "FAIL: hostPath mount was not refused" >&2; echo "$out" >&2; exit 1; }
echo "refused as expected"

echo "=== container apply: busybox httpd on :8080, host network, docroot on a volume ==="
must --resource container --op apply --name web --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always --volumes '["www:/www"]' \
	--command '["sh","-c","echo workload-ok > /www/index.html && exec httpd -f -p 8080 -h /www"]'

# Wait until the listener is up in the shared netns (pull + sandbox + start).
i=0
until ex popcache "ss -ltn 'sport = :8080' | grep -q LISTEN"; do
	i=$((i+1)); [ $i -gt 40 ] && { echo "container never listened on :8080" >&2; $DC logs --tail 40 workloadnode >&2; exit 1; }
	sleep 3
done
echo "--- container diff (empty = in sync) ---"
cli --resource container --op diff

echo "=== client -> VIP:8080 (expect workload-ok) ==="
ok=0
for i in 1 2 3; do
	body=$(ex client "curl -s -m 3 http://$VIP:8080/" || true)
	echo "try $i: ${body:-<no response>}"
	[ "$body" = "workload-ok" ] && ok=$((ok+1))
done

echo "=== a command that does not exist: container diff says why it does not start ==="
cli --resource container --op apply --name nocmd --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always --command '["/no/such/command"]' >/dev/null
why='nocmd: .*Container/StartFailed: start container: .*/no/such/command'
i=0
until out=$(cli --resource container --op diff) && echo "$out" | grep -q "$why"; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "FAIL: container diff does not say why nocmd does not start" >&2; echo "$out" >&2; exit 1; }
	sleep 3
done
echo "$out"
if echo "$out" | grep -q ' web: '; then echo "FAIL: web drifted while nocmd failed" >&2; exit 1; fi
must --resource container --op delete --name nocmd

echo "=== disk_limit_bytes: 64 MiB in the root filesystem and 8 MiB in a volume, 32 MiB allowed ==="
out=$(cli --resource container --op apply --name disk --node workload/node1 \
	--image docker.io/library/busybox:1.37 --disk_limit_bytes 32)
echo "$out" | grep -q 'disk_limit_bytes 32: below' || { echo "FAIL: a disk_limit_bytes of 32 was not refused" >&2; echo "$out" >&2; exit 1; }
disk_apply() {
	must --resource container --op apply --name disk --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --volumes '["diskvol:/v"]' \
		--command '["sh","-c","dd if=/dev/urandom of=/fill bs=1M count=64 && dd if=/dev/urandom of=/v/fill bs=1M count=8 && cat /proc/sys/kernel/random/uuid >> /v/starts && exec sleep 86400"]' "$@"
}
disk_apply --disk_limit_bytes 33554432
i=0
until out=$(cli --resource container --op diff) && line=$(echo "$out" | grep ' disk: .*Disk/QuotaExceeded: uses [0-9]* bytes .*volume diskvol ') \
	&& layer=$(echo "$line" | sed 's/.*(writable layer \([0-9]*\),.*/\1/') && [ "$layer" -ge 67108864 ]; do
	i=$((i+1)); [ $i -gt 30 ] && { echo "FAIL: container diff does not say that disk is over its limit" >&2; echo "$out" >&2; exit 1; }
	sleep 3
done
echo "$line"
out=$(cli --resource container --op get --name disk)
echo "$out" | grep -q "$WL: writable layer $layer, volume diskvol [0-9]*; limit 33554432; measured " || { echo "FAIL: container get has no disk_usage" >&2; echo "$out" >&2; exit 1; }
vol=$(cli --resource container --op volumes --volume diskvol | sed -n 's/.* uses \([0-9]*\) bytes.*/\1/p')
[ "${vol:-0}" -ge 8388608 ] && [ "$vol" -lt 16777216 ] || { echo "FAIL: container volumes: diskvol uses '$vol'" >&2; exit 1; }
cli --resource stats --op scrape-metrics --common_name $WL | grep -qE 'ksdk_workload_container_writable_layer_bytes\{[^}]*disk[^}]*\} [1-9]' || { echo "FAIL: no writable layer in /metrics" >&2; exit 1; }
disk_apply --disk_limit_bytes 134217728
out=$(cli --resource container --op diff)
echo "$out" | grep -q '^ALLOWED' || { echo "FAIL: container diff" >&2; echo "$out" >&2; exit 1; }
if echo "$out" | grep -q ' disk: '; then echo "FAIL: disk is in container diff within its limit" >&2; echo "$out" >&2; exit 1; fi
[ "$(ex workloadnode 'wc -l < /volumes/diskvol/starts')" -eq 1 ] || { echo "FAIL: disk was recreated" >&2; exit 1; }
must --resource container --op delete --name disk
i=0
until cli --resource container --op delete-volume --volume diskvol --node workload/node1 | grep -q 'volume diskvol deleted'; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "FAIL: diskvol not deleted" >&2; exit 1; }
	sleep 3
done

echo "=== disk_limit_action stop: what goes on writing is stopped, and stays so ==="
fail() { echo "FAIL: $1" >&2; echo "$out" >&2; exit 1; }
wait_for() { # what is wrong otherwise, the pattern, then the cli's arguments
	what=$1 pattern=$2; shift 2
	i=0
	until out=$(cli "$@") && echo "$out" | grep -q "$pattern"; do
		i=$((i+1)); [ $i -gt 30 ] && fail "$what"
		sleep 3
	done
}
hog_apply() { # the file it writes to, then more arguments
	f=$1; shift
	must --resource container --op apply --name hog --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --volumes '["hogvol:/v"]' --stop_timeout 1 \
		--command '["sh","-c","echo start >> /v/starts; while :; do head -c 1048576 /dev/urandom >> '$f'; sleep 0.2; done"]' "$@"
}
hog_apply /v/log --disk_limit_bytes 16777216 --disk_limit_action stop
wait_for "hog is not stopped for its volume" ' hog disk: Disk/StoppedForDisk: .*volume hogvol .*its volumes are within the limit' --resource container --op diff
echo "$out" | grep ' hog'
size=$(ex workloadnode 'stat -c %s /volumes/hogvol/log')
sleep 45 # longer than any backoff it could have, and several passes and converges
[ "$(ex workloadnode 'stat -c %s /volumes/hogvol/log')" -eq "$size" ] || fail "hog still writes"
[ "$(ex workloadnode 'wc -l < /volumes/hogvol/starts')" -eq 1 ] || fail "hog was started again over its limit"
ex workloadnode 'rm /volumes/hogvol/log'
i=0
until [ "$(ex workloadnode 'wc -l < /volumes/hogvol/starts')" -ge 2 ]; do
	i=$((i+1)); [ $i -gt 30 ] && fail "hog does not start again with its volume emptied"
	sleep 2
done
ex workloadnode 'rm -f /volumes/hogvol/*'
hog_apply /fill --disk_limit_bytes 16777216 --disk_limit_action stop
wait_for "hog is not stopped for its writable layer" ' hog disk: Disk/StoppedForDisk: .*(writable layer .*apply it again' --resource container --op diff
echo "$out" | grep ' hog'
n=$(ex workloadnode 'wc -l < /volumes/hogvol/starts')
ex workloadnode 'touch /run/e2e-agent-hold; pkill -9 -x workloadagent; sleep 2; rm /run/e2e-agent-hold'
sleep 45
wait_for "hog is not held by the next agent" ' hog disk: Disk/StoppedForDisk: .*apply it again' --resource container --op diff
[ "$(ex workloadnode 'wc -l < /volumes/hogvol/starts')" -eq "$n" ] || fail "the next agent started hog again"
hog_apply /fill --disk_limit_bytes 1073741824 --disk_limit_action stop
i=0
until [ "$(ex workloadnode 'wc -l < /volumes/hogvol/starts')" -gt "$n" ]; do
	i=$((i+1)); [ $i -gt 30 ] && fail "hog does not start again when it is applied"
	sleep 2
done
must --resource container --op delete --name hog
wait_for "hogvol not deleted" 'volume hogvol deleted' --resource container --op delete-volume --volume hogvol --node workload/node1

echo "=== the volume: listed, kept while web is declared, orphaned after, deleted when told to ==="
out=$(cli --resource container --op volumes)
echo "$out" | grep -q "$WL www: declared by web given to web at " || fail "www is not listed as web's"
out=$(cli --resource container --op delete-volume --volume www --node workload/node1)
echo "$out" | grep -q 'used on .* by the declared container(s) web' || fail "the volume of a declared container was not refused"
ex workloadnode "test -s /volumes/www/index.html" || fail "the refused delete-volume removed files"
must --resource container --op delete --name web
i=0
until out=$(cli --resource container --op volumes --volume www) && echo "$out" | grep -q "www: orphaned given to web at "; do
	i=$((i+1)); [ $i -gt 20 ] && fail "www is not orphaned"
	sleep 3
done
echo "$out"
ex workloadnode "test -s /volumes/www/index.html" || fail "www did not outlive web"
out=$(cli --resource container --op delete-volume --volume www --node workload/node1)
echo "$out" | grep -q 'volume www deleted' || fail "delete-volume"
[ -z "$(ex workloadnode 'ls -A /volumes')" ] || fail "something is left in the volume root"
out=$(cli --resource container --op volumes)
if echo "$out" | grep -q 'www'; then fail "www is still listed"; fi

echo "=== files of deleted volumes: a new agent removes them, and what it cannot is an alert ==="
rest=.deleted-old.AAAAAAAAAAAAAAAAAAAAAAAAAA # as the agent names them
stuck=.deleted-old.BBBBBBBBBBBBBBBBBBBBBBBBBB
ex workloadnode "touch /run/e2e-agent-hold; pkill -9 -x workloadagent; mkdir -p /volumes/$rest/sub /volumes/$stuck/disk && mount -t tmpfs none /volumes/$stuck/disk && touch /volumes/$stuck/disk/keep && rm /run/e2e-agent-hold"
wait_for "no reason for what is left" "deleted, but files are left in /volumes/$stuck: a filesystem is mounted at" --resource container --op volumes
wait_for "no alert for what is left" "volume_files_left" --resource alert --op list
ex workloadnode "! test -e /volumes/$rest && test -e /volumes/$stuck/disk/keep" || fail "the new agent did not remove $rest, or emptied a mounted filesystem"
out=$(cli --resource container --op delete-volume --volume $stuck --node workload/node1)
echo "$out" | grep -q 'a filesystem is mounted at' || fail "the node did not refuse what has a mount in it"
ex workloadnode "umount /volumes/$stuck/disk"
out=$(cli --resource container --op delete-volume --volume $stuck --node workload/node1)
echo "$out" | grep -q "volume $stuck deleted" || fail "delete-volume of what is left"
i=0
while out=$(cli --resource alert --op list) && echo "$out" | grep -q volume_files_left; do
	i=$((i+1)); [ $i -gt 30 ] && fail "the alert stays"
	sleep 3
done

echo "=== result ==="
if [ "$ok" -eq 3 ]; then echo "PASS: 3/3 VIP:8080 reached the CRI workload"; else echo "FAIL: $ok/3"; exit 1; fi
