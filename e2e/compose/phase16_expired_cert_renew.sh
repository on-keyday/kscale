#!/bin/sh
# Phase 16: a node whose machine certificate expired while the control plane was
# down comes back by itself, without a bootstrap token.
#
# The CP runs with --expired-renew-window 10m (docker-compose.yml): update_cert
# accepts a machine certificate up to 10m past its NotAfter. The node's agent
# (client.Enroll in the dataplane reconnect loop) renews an expired cached
# certificate with itself before connecting.
#
# Steps: fresh CP; mint exp1's net token for a LIFE-second certificate; start
# expnode and wait for it to join; delete its token file; stop the CP for LIFE+30s
# (the certificate expires meanwhile); start the CP.
# Checks:
#   - exp1 joins the restarted CP (CP log, common_name=exp1...) within 120s;
#   - its log shows that the expired cached certificate was renewed;
#   - its bootstrap token shows as used by it, and another can be revoked by its id;
#   - the restarted CP measures its clock, which is the CP's own here (docs/node-clock.md).
# SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
LIFE=90
NODE=exp1.net.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
fail() { echo "FAIL: $*" >&2; $DC --profile expired logs --tail 40 cp expnode >&2; exit 1; }
joined_since() { $DC logs --no-log-prefix cp 2>&1 | tail -n +$(($1 + 1)) | grep -q "dataplane node joined.*common_name=$NODE"; }

./build.sh
$DC --profile expired --profile datapath down -v >/dev/null 2>&1 || true
$DC up --build -d cp

echo "=== exp1: authority + token for a ${LIFE}s certificate ==="
# The demo seeds authorities for node1 only (see phase 9). Retry until the CP answers.
i=0
until cli --resource authority --op apply --authority_name exp1.net.dp.system | grep -q '^ALLOWED'; do
	i=$((i+1)); [ $i -gt 20 ] && fail "authority apply for exp1 never succeeded"
	sleep 3
done
tok=$(cli --resource bootstrap-token --op issue --duration 5m --appName net \
	--domain net.dp.system.kscale.local --expires_period ${LIFE}s |
	python3 -c 'import sys,json; t=sys.stdin.read(); print(json.loads(t[t.index("{"):])["token"])') ||
	fail "could not mint exp1's net token"
[ -n "$tok" ] || fail "could not mint exp1's net token"
$DC run --rm cli sh -c "mkdir -p /data/exp1 && echo $tok | base64 -d > /data/exp1/bootstrap.net.token" 2>&1 | grep -vE "Container kscale" || true

$DC --profile expired up -d expnode
i=0
until joined_since 0; do
	i=$((i+1)); [ $i -gt 30 ] && fail "expnode never joined"
	sleep 2
done
echo "exp1 joined; removing its bootstrap token"
$DC run --rm cli rm -f /data/exp1/bootstrap.net.token 2>&1 | grep -vE "Container kscale" || true

echo "=== stop the CP for $((LIFE + 30))s (exp1's certificate expires meanwhile) ==="
docker stop "$($DC ps -q cp)" >/dev/null
sleep $((LIFE + 30))
n0=$($DC logs --no-log-prefix cp 2>&1 | wc -l)
docker start "$($DC ps -q -a cp)" >/dev/null

i=0
until joined_since "$n0"; do
	i=$((i+1)); [ $i -gt 60 ] && fail "exp1 did not rejoin within 120s of the CP restart"
	sleep 2
done
echo "PASS: exp1 rejoined the restarted CP"
# The agent reads its token only when it has no saved certificate, and the token
# was deleted anyway: the rejoin must come from renewing the expired certificate.
$DC --profile expired logs --no-log-prefix expnode 2>&1 | grep -q "using a renewed certificate in place of the expired cache" ||
	fail "exp1 rejoined, but its log shows no renewal of the expired certificate"
echo "PASS: exp1 renewed its expired certificate (no bootstrap token)"

echo "=== the token's record: by id, without the secret, over the CP restart ==="
id=$(echo "$tok" | base64 -d | sha256sum | cut -c1-16)
rec=$(cli --resource bootstrap-token --op get --id "$id")
echo "$rec" | grep -q '"used"' && echo "$rec" | grep -q "$NODE" || fail "the record of token $id does not show who used it: $rec"
list=$(cli --resource bootstrap-token --op list)
echo "$list" | grep -q "$id" || fail "token $id is not in the list: $list"
unused=$(cli --resource bootstrap-token --op issue --duration 5m --appName net \
	--domain net.dp.system.kscale.local --expires_period 1h |
	python3 -c 'import sys,json; t=sys.stdin.read(); print(json.loads(t[t.index("{"):])["id"])') || fail "issue returned no id"
cli --resource bootstrap-token --op revoke --id "$unused" >/dev/null
cli --resource bootstrap-token --op get --id "$unused" | grep -q '"revoked"' || fail "token $unused was not revoked by its id"
if { echo "$list"; $DC logs --no-log-prefix cp 2>&1; } | grep -qF "$tok"; then fail "the token's secret is in the list or the CP's log"; fi
echo "PASS: tokens are listed and revoked by id, and the secret is in neither the list nor the CP's log"

echo "=== the CP measures exp1's clock ==="
i=0
until offset=$(cli --resource stats --op scrape-metrics --common_name controlplane |
	grep -oE 'kscale_node_clock_offset_seconds\{node=[^}]*exp1\.net[^}]*\} [-+.0-9e]+'); do
	i=$((i+1)); [ $i -gt 15 ] && fail "no clock offset of exp1 in the CP's metrics"
	sleep 3
done
echo "$offset"
echo "$offset" | awk '{ exit !($2 > -1 && $2 < 1) }' || fail "exp1 shares the CP's clock, but: $offset"
echo "PASS: exp1's clock is measured, and is the CP's"
