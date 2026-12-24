#!/bin/sh
# Phase 24: peer_ports opened to a group (docs/peer-groups.md), from the declarations
# to the pods. One workload node: between two nodes the control plane's plan and the
# agent's part have unit tests (reconcile, cmd/workloadagent), and phases 17 and 18 run
# the datapath.
#
# "api" serves :8080 and opens it to the group "workers"; "inside" is in the group,
# "outside" is not. Each caller asks the pods' gateway every second. Checks:
#   - before anybody is in the group, container get names it;
#   - "inside" reaches api, "outside" does not;
#   - "outside" joins the group: it reaches api, and api's declaration has the same
#     revision and its container is the same one, as is the caller's;
#   - "inside" leaves the group: it no longer reaches api, "outside" still does.
# SYSTEM docker only; needs registry access (busybox, pause).
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
WL=node1.workload.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
caller() { # $1 name, $2 peer_groups (JSON)
	must --resource container --op apply --name "$1" --node workload/node1 \
		--image docker.io/library/busybox:1.37 --restart always --network pod --volumes "[\"$1:/out\"]" --peer-groups "$2" \
		--command '["sh","-c","echo x >> /out/starts; n=0; while :; do n=$((n+1)); r=$(wget -T 2 -q -O - http://169.254.1.1:8080/ 2>/dev/null) || r=none; echo $n $r > /out/new; mv /out/new /out/last; sleep 1; done"]'
}
last() { ex workloadnode "cat /volumes/$1/last 2>/dev/null" || true; }
# A try that began after this call: two more than the last one written.
fresh() { # $1 caller -> what it got
	was=$(last "$1" | cut -d' ' -f1); i=0
	while now=$(last "$1"); [ "$(echo "${now:-0}" | cut -d' ' -f1)" -lt $((${was:-0} + 2)) ]; do
		i=$((i+1)); [ $i -gt 40 ] && { echo stuck; return; }
		sleep 1
	done
	echo "$now" | cut -d' ' -f2
}
becomes() { # $1 caller, $2 what it is to get; up to ~40 tries
	i=0
	until got=$(fresh "$1"); [ "$got" = "$2" ]; do
		i=$((i+1)); [ $i -gt 12 ] && { echo "FAIL: $1 got $got, want $2" >&2; return 1; }
	done
	echo "$1: $got"
}
revision() { cli --resource container --op get --name "$1" | grep -oE '"revision": *"?[0-9]+' | grep -oE '[0-9]+$' || true; }
starts() { ex workloadnode "wc -l < /volumes/$1/starts" | tr -d ' '; }

sh ./phase3_dummy.sh
echo "=== start workload node ==="
$DC --profile workload-cri up --build -d workloadnode
i=0
until cli --resource node --op list | grep -q "\"$WL\""; do
	i=$((i+1)); [ $i -gt 20 ] && { echo "workload node never joined" >&2; $DC logs --tail 30 workloadnode >&2; exit 1; }
	sleep 3
done
must --resource interface --op apply --node $WL --interface eth0
must --resource cplane-file --op upload --file-name netdp.o --content /objs/netdp.o
must --resource dp-object --op apply --name netdp-wl --node $WL --slot netdp --files main=netdp.o

fail=0
check() { # $1 what, then the command
	what=$1; shift
	if "$@"; then echo "PASS: $what"; else echo "FAIL: $what"; fail=1; fi
}

echo "=== api opens :8080 to the group workers ==="
must --resource container --op apply --name api --node workload/node1 \
	--image docker.io/library/busybox:1.37 --restart always --network pod --volumes '["api:/out"]' --peer-ports '["tcp:8080:group:workers"]' \
	--command '["sh","-c","echo x >> /out/starts; mkdir -p /www && echo peer-ok > /www/index.html && exec httpd -f -p 8080 -h /www"]'
names_group() { cli --resource container --op get --name api | grep 'api peer_ports: no other container has'; }
check "container get names the group nobody is in" names_group
caller inside '["workers"]'
caller outside '[]'

check "the caller in the group reaches api" becomes inside peer-ok
check "the caller outside the group does not" [ "$(fresh outside)" = none ]
rev=$(revision api); began=$(starts api); obegan=$(starts outside)
echo "api: revision $rev, started $began time(s)"

echo "=== outside joins the group ==="
caller outside '["workers"]'
check "it reaches api once it is in the group" becomes outside peer-ok
check "api's declaration did not change" [ -n "$rev" -a "$(revision api)" = "$rev" ]
check "neither container was made again" [ "$(starts api) $(starts outside)" = "$began $obegan" ]

echo "=== inside leaves the group ==="
caller inside '[]'
check "it no longer reaches api" becomes inside none
check "the other one still does" [ "$(fresh outside)" = peer-ok ]
[ $fail -eq 0 ] || $DC logs --tail 40 workloadnode
exit $fail
