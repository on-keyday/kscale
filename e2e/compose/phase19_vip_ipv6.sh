#!/bin/sh
# Phase 19: an IPv6 VIP beside the IPv4 one. client -> [VIP6]:80 -> l4lb XDP
# (IPv6 in IPv4, protocol 41) -> popcache's node (netagent: sit tunnel, VIP6 on lo)
# -> popcache -> DSR reply over IPv6.
#
# Checks:
#   - before it, the node has no sit tunnel;
#   - with it, popcache answers 200 on the IPv6 VIP 3/3, and still on the IPv4 VIP;
#   - the net agent reports both VIPs;
#   - after `vip delete` of the IPv6 one, no node reports it, has it in its checkpoint or
#     on lo, its tunnel is gone, it does not answer, and the IPv4 VIP still does.
# The compose network has no IPv6: the script gives the containers addresses. The
# transport (TCP and UDP, full-size segments) is l4lbdrv's TestL4LBVIPFamilies.
#
# Builds on phase3_dummy.sh (fresh CP, real XDP, dummy.o on veth peers, checksum
# offload off). SYSTEM docker only.
set -e
cd "$(dirname "$0")"
export DOCKER_HOST=unix:///var/run/docker.sock
DC="docker compose -p kscale"
VIP=192.0.2.10
VIP6=2001:db8::10
NET=node1.net.dp.system.kscale.local
cli() { $DC run --rm cli cli --addr 10.5.0.2:9443 --data /data --role admin "$@" 2>&1 | grep -vE "level=INFO|Container kscale"; }
must() { out=$(cli "$@"); echo "$out" | grep -q '^ALLOWED' || { echo "setup op failed: $*" >&2; echo "$out" >&2; exit 1; }; }
ex() { $DC exec -T "$1" sh -c "$2"; }
fail() { echo "FAIL: $*" >&2; $DC logs --tail 30 net l4lb >&2; exit 1; }
get() { ex client "curl -g -s -m 3 -o /dev/null -w '%{http_code}' 'http://$1/'" || true; }
sits() { ex popcache "ip -o link show type sit | grep -v sit0 | wc -l" | tr -d '\r'; }

sh ./phase3_dummy.sh

# An origin that answers 200: without one popcache answers 502, as it does when it is broken.
$DC exec -T popcache sh -c 'cat > /origin.sh && chmod +x /origin.sh' <<'EOF'
#!/bin/sh
while read -r line && [ "$line" != "$(printf '\r')" ]; do :; done
printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\n\r\norigin-ok\n'
EOF
$DC exec -d popcache nc -lk -s 127.0.0.1 -p 8099 -e /origin.sh
must --resource popcache-config --op apply --name default --origin http://127.0.0.1:8099
i=0
until [ "$(get $VIP)" = 200 ]; do
	i=$((i+1)); [ $i -gt 20 ] && fail "the IPv4 VIP does not answer 200 before the IPv6 one is there"
	sleep 1
done

[ "$(sits)" = 0 ] || fail "sit tunnels on the node without an IPv6 VIP"

n=3
for c in l4lb popcache client; do
	ex $c "sysctl -wq net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.eth0.disable_ipv6=0 net.ipv6.conf.lo.disable_ipv6=0; ip -6 addr add 2001:db8:5::$n/64 dev eth0 nodad"
	n=$((n+1))
done
ex client "ip -6 route replace $VIP6/128 via 2001:db8:5::3 dev eth0"

must --resource vip --op apply --vip $VIP6
i=0
until ex popcache "ip -6 addr show dev lo | grep -q $VIP6" && [ "$(sits)" = 1 ]; do
	i=$((i+1)); [ $i -gt 20 ] && fail "the net agent did not set up the IPv6 VIP"
	sleep 1
done
sleep 2

echo "=== result ==="
res=0
ok=0
for i in 1 2 3; do
	code=$(get "[$VIP6]"); echo "try $i: HTTP $code"
	[ "$code" = 200 ] && ok=$((ok+1))
done
[ $ok -eq 3 ] && echo "PASS: 3/3 on the IPv6 VIP answered by popcache" || { echo "FAIL: $ok/3 on the IPv6 VIP"; res=1; }
code=$(get $VIP)
[ "$code" = 200 ] && echo "PASS: the IPv4 VIP still answers (HTTP $code)" || { echo "FAIL: the IPv4 VIP got '$code'"; res=1; }
# applied_on follows the node's next stats.
for v in $VIP $VIP6; do
	i=0
	until cli --resource vip --op get --vip $v | grep -q "$NET"; do
		i=$((i+1)); [ $i -gt 10 ] && break
		sleep 2
	done
	[ $i -le 10 ] && echo "PASS: $v is applied on $NET" || { echo "FAIL: $v is not reported by $NET"; res=1; }
done

echo "=== vip delete ==="
must --resource vip --op delete --vip $VIP6
i=0
while $DC exec -T popcache sh -c "ip -6 addr show dev lo" | grep -q $VIP6 || [ "$(sits)" != 0 ]; do
	i=$((i+1)); [ $i -gt 10 ] && break
	sleep 1
done
[ $i -le 10 ] && echo "PASS: the node has neither the deleted VIP nor its tunnel" || { echo "FAIL: the node kept the deleted VIP or its tunnel"; res=1; }
code=$(get "[$VIP6]")
[ -z "$code" ] || [ "$code" = 000 ] && echo "PASS: the deleted VIP does not answer" || { echo "FAIL: the deleted VIP answers (HTTP $code)"; res=1; }
code=$(get $VIP)
[ "$code" = 200 ] && echo "PASS: the IPv4 VIP answers (HTTP $code)" || { echo "FAIL: after the delete the IPv4 VIP got '$code'"; res=1; }
for c in l4lb net; do
	# The files are there (the IPv4 VIP is in them) and do not name the deleted one.
	if ex $c "cat /data/applied.$c.json" >/tmp/applied.$$ && grep -q "$VIP\"" /tmp/applied.$$ && ! grep -q "$VIP6" /tmp/applied.$$; then
		echo "PASS: $c's checkpoint has the IPv4 VIP only"
	else
		echo "FAIL: $c's checkpoint:"; cat /tmp/applied.$$; res=1
	fi
	rm -f /tmp/applied.$$
done
i=0
while cli --resource vip --op get --vip $VIP6 | grep -q "dp.system"; do
	i=$((i+1)); [ $i -gt 10 ] && break
	sleep 2
done
[ $i -le 10 ] && echo "PASS: no node reports the deleted VIP" || { echo "FAIL: still applied: $(cli --resource vip --op get --vip $VIP6)"; res=1; }
exit $res
