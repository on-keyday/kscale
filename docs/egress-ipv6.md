# Egress over IPv6

A pod-network container starts connections only to what its `egress` declares. A
destination can be an IPv6 address or range, in brackets:

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 --network pod \
  --egress '["tcp:[2001:db8:5::/48]:443", "udp:[2001:db8:5::53]:53", "tcp:203.0.113.0/24:443"]'
```

| entry | allows |
|---|---|
| `tcp:[2001:db8:5::/48]:443` | that range on one port |
| `tcp:[2001:db8:5::7]` | that address on every port |
| `tcp:[::/0]:443` | the IPv6 internet; `tcp:0.0.0.0/0:443` allows IPv4 only |

A [DNS name](egress-by-name.md) (`tcp:api.example.com:443`) allows the IPv6 addresses in its
AAAA records, as well as the IPv4 ones in its A records.

A container without such entries sends nothing over IPv6, except answers from the
[IPv6 VIP](vip-ipv6-pods.md).

## How it works

The connection leaves from the node: the datapath replaces the pod's address with an IPv6
address of the node's bound interface, and the port with one of the ports that IPv4 egress
uses. The limits on sessions and ports, `egress_max_age` and
[`container egress_owner`](egress-owner.md) cover both families together. ICMPv6 errors about a
connection, such as Packet Too Big, reach the pod.

The source is a global address of the interface that is neither the VIP nor a temporary
(privacy) address. An address of the internet is preferred to a unique local one. If the
node loses the address, the open connections end.

**Never reachable:** the node's own addresses and the VIP, the pods' addresses, link-local
and multicast, and the ranges that lead to an IPv4 address (IPv4-mapped, NAT64
`64:ff9b::/96`, 6to4, Teredo), which would get around the rules for IPv4.

**Only by an entry at least as specific:** unique local addresses (`fc00::/7`), and the
networks that the node is on. The node's neighbours have addresses of the internet in
IPv6, so `tcp:[::/0]:443` would reach them otherwise. These networks are those of the node's
addresses (the /64 around an address that has none) and those that its main routing table
reaches without a gateway, from /16 on. The agent logs them as `IPv6 networks of the node`,
and looks for new ones when it starts, right before a new container gets its egress, and every
`--converge-interval` (30 seconds), also while no control plane answers or the container runtime
hangs. Until it has read them once, and while it cannot write them into the datapath, nothing
leaves over IPv6. If it cannot read them later, those it read last stay in force.

A DNS name opens none of these, however specific the address in the answer is: whoever runs
the name chooses it.

## Limits

- **Other networks of the same site are not known to the node**, and `[::/0]` reaches them, as
  does a DNS name whose AAAA record points there.
  Declare the ranges the container needs, or filter at the router. The same goes for the
  IPv6 addresses of the l4lb fronts, which the datapath knows by their IPv4 addresses only.
- **A network that the node joins while the agent is stopped** is reached by `[::/0]` until the
  agent runs again and has read the networks, if the node keeps its IPv6 address: a pinned
  datapath (`--netdp-pin-dir`) goes on with the networks of before. If the agent logs that it
  cannot drive that datapath, this lasts until an object loads.
- NAT64 with a prefix of the site's own is not recognised either: `[::/0]` reaches IPv4
  addresses through it, private ones too if the translator lets them pass. So does a DNS
  name.
- `dns:` servers are IPv4.
- The pod's own address is a unique local one. For a name with addresses of both families,
  programs that follow RFC 6724 dial IPv4 first. One that dials IPv6 first, on a node without
  an IPv6 source, waits until its attempt times out: the packets are dropped without an answer.
- TCP and UDP only, without extension headers or fragments. No ping.
- `peer_ports` and `local_ports` are IPv4.

## When nothing is reachable over IPv6

| the agent's log says | meaning |
|---|---|
| `the loaded object was built before it` | load the new `netdp.o` |
| `has no IPv6 address to send from` | the bound interface has no usable IPv6 address, or the agent has not read the node's networks yet or cannot write them: then `node IPv6 addresses and networks` in its log says why |
| `until the object takes what limits it` | the node's addresses and networks, or the pods' entries, did not go into the object that was just loaded. The other traffic goes on, and the agent tries again every `--converge-interval` |
| `has no IPv6 address` about a pod | the container is older than the pods' IPv6 addresses: make it again |

The first, second and fourth are logged only for a container that declares an IPv6 address or
range, not for one that declares only DNS names. For that one, check that the last
`IPv6 egress snat source` in the log has an address, and that the container is not older than
the pods' IPv6 addresses.

`container diff` says `nothing is reachable over IPv6` if the node's agent is too old. If
`out_denied` grows (`ksdk_workload_netdp_out_denied_total`), see [pod-drops.md](pod-drops.md)
for what was dropped.

## Older versions

- **An older agent** is sent the container without the IPv6 entries. The container keeps
  running, with its other destinations. `container diff` says what is missing, and so does the
  container's next `container apply`, in `apply_warnings`.
- **An older agent that takes over the datapath of a newer one** ends the pods' IPv6
  egress at its first sync.
- **An older agent that cannot reach the control plane** restores the containers that the newer
  one recorded (`--restore-after`), with the IPv6 entries, and refuses those that have any: one
  that runs loses its ports and all its egress, and after a reboot it does not start. This
  lasts until the control plane connects. So roll an agent back while the control plane is
  reachable, and check with `node list` that the agent has connected (its record is then without
  the entries), or take the IPv6 entries out first.
- **An older `netdp.o`** passes nothing over IPv6. The other egress goes on. The connections
  over IPv6 end when it is loaded.
- **An older control plane** refuses the entries at `container apply`. If they were declared
  before it was rolled back, it sends them as it finds them: a newer agent takes them, an older
  one refuses the container, which loses its VIP ports as well. So take the IPv6 entries out
  before both sides go back.
