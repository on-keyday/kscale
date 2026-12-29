# Egress by DNS name

A pod-network container starts connections only to what its `egress` declares.
A destination can be a DNS name instead of an address or CIDR, for services
whose addresses change:

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 --network pod \
  --dns '["198.51.100.53"]' \
  --egress '["dns:198.51.100.53", "tcp:api.example.com:443", "tcp:*.cdn.example.com:443"]'
```

| entry | allows |
|---|---|
| `tcp:api.example.com:443` | that name (no port: every port; `udp:` likewise) |
| `tcp:*.cdn.example.com:443` | every name below `cdn.example.com`, at any depth, not `cdn.example.com` itself |
| `dns:198.51.100.53` | UDP and TCP port 53 of that server, and belief in its answers about the names above |

A name needs at least one `dns:` entry. Declare the server the container really
asks: the one in its `dns` ([container-dns.md](container-dns.md)). A server that is the node itself
(`127.0.0.53`, the node's own address) is not reachable from a pod.

## How it works

The datapath reads the UDP answers of the declared servers as they come back to
the pod. If the question is an A or AAAA question for a declared name, the pod may open
connections to the addresses in the answer, from before the answer reaches it.

- **IPv4 and IPv6:** an entry opens both. The `dns:` server has an IPv4 address and gives
  AAAA records as well. On a node without an [IPv6 source](egress-ipv6.md#how-it-works)
  the AAAA records still reach the pod, but their addresses are not opened. If the node
  gets a source later, they are from the pod's next lookup.
- **For how long:** the lowest TTL in the answer up to that address, at least 1
  minute and at most 24 hours. After that, new connections are dropped until the
  pod looks the name up again. An open TCP connection goes on, and so does UDP
  from a source port the address has answered, for as long as the pod keeps
  sending (a pause of 5 minutes ends it).
- **Removing the entry**, or the `dns:` server that gave the address, also cuts
  the open connections. A wildcard that also covers a removed name allows its
  addresses again from the pod's next lookup.
- **Never opened by name:** private, loopback, link-local, multicast and reserved
  ranges, the node, its pods and the l4lb fronts (by their IPv4 addresses), whatever the
  name answers. Over IPv6 also the [networks that the node is on](egress-ipv6.md#how-it-works).
  For such a destination, declare its address.
- **At most 1024** IPv4 addresses per pod, counted once for each proto and port, and as
  many IPv6 ones. Beyond that, new ones are not opened until old ones expire.

## Limits

- An address is what is allowed. Other names that share it (a CDN) are reachable
  through it, on the declared ports.
- Whoever runs a declared name, or a name below a declared wildcard, chooses the
  addresses. Do not declare a wildcard under which strangers can get a name
  (`*.co.uk`, a hosting provider's shared domain).
- The answers are believed by their source address. The network has to drop packets
  from outside that carry the DNS server's address as their source: without that,
  a program in the pod and a helper outside can together open any public address.
  A resolver on the node's own network, behind a router that filters such packets,
  is safer than a public one.
- Other nodes and the control plane are not special: on a public address, a name
  can point to them. Over IPv6 the machines of a site mostly have public addresses, and
  only the networks that the node itself is on are closed: filter the others at the
  router ([egress-ipv6.md](egress-ipv6.md#limits)).
- Not learned: answers over TCP ([below](#answers-over-tcp)), DNS over TLS or HTTPS,
  and a name more than 32 labels below the declared one. An answer in IP
  fragments does not reach the pod.
- A program that keeps an address longer than its TTL and then opens a new
  connection is refused.

## When a name is not reachable

Counters of the node (`ksdk_workload_netdp_*`):

| counter | meaning when it grows |
|---|---|
| `dns_learned_total` | addresses are learned; if it does not grow, the container asks another server, asks over TCP, or asks for another name |
| `dns_refused_total` | the name answers with an address that is never opened by name |
| `dns_full_total` | the pod's 1024 or the node's 32768 of one family are used up |
| `out_egress_expired_total` | the program uses an address past its TTL |
| `dns_truncated_total` | the UDP answer about a declared name was truncated: see below |

### Answers over TCP

Most programs ask again over TCP when the server marks its UDP answer as truncated,
usually because it is too long. The addresses in the TCP answer are not opened. If the
truncated answer had some of them, as with some servers, only those are.

By default glibc and musl (Alpine) take answers up to 512 bytes, about 28 IPv4 or 16 IPv6
addresses. That is rarely too few for IPv4 (IPv6 was not measured): a public resolver was
asked in December 2026 for the A records of 5000 popular
domains and 59 names of registries, clouds and CDNs, each also with `www.` in front. Of
its 8011 answers with addresses, 1 was truncated at 512 bytes and none at 1232.

If it happens to a name you need:

- glibc: set `RES_OPTIONS=edns0` in the container's environment. It then takes 1200
  bytes over UDP.
- musl has no such option. Declare the service's address range, or use an image with
  glibc.
- A program that always asks over TCP (`use-vc` in glibc) has to be set to use UDP. No
  counter grows in this case.

## Older versions

Update the agents and load the new `netdp.o` before declaring a name. On an older
`netdp.o` the agent logs that nothing is reachable by name.

An agent from before egress by name, after a rollback for example, cannot take
names. The control plane leaves them out for it and sends each `dns:` server as
`udp:` and `tcp:` port 53:

- The container keeps running, with its VIP ports and its other destinations, and
  can still resolve names.
- Nothing is reachable by name on that node, and open connections to learned
  addresses end. `container diff` says so, and so does the container's next
  `container apply`, which succeeds with `apply_warnings`. The names work again after
  the update.
- If the container also declares a field that the agent lacks (`dns` is newer than
  names), it is withheld as a whole and removed from that node, as for any such field
  ([workload_service.md](../protobuf/proto/workload_service.md)).

Take the names out of the declarations before the rollback, and wait until that has
reached the nodes, in these two cases:

- **The control plane goes back too**, to one that does not leave the names out. The
  older agent then refuses the container: one that runs loses its VIP ports as well.
  The same happens on a node whose older agent cannot reach the control plane and
  restores the last declarations by itself.
- **The agent or the `netdp.o` that the node runs before the rollback was built before the
  servers were marked** (`EGRESS_ALLOW_TRUSTED` in `netdp.c`). There the names and what
  was learned stay in force under an older agent that takes a pinned datapath over
  (`--netdp-pin-dir`), also for another pod that gets the same IP, until it loads an
  object itself. It does that when the control plane connects; without a control plane,
  or if the load fails, they stay. With both newer, the datapath stops believing them at
  the older agent's first sync.

An agent or a `netdp.o` that has the names, but is from before AAAA records were read, opens
only a name's IPv4 addresses.

**The update of both opens the IPv6 addresses for the containers that declare names already**,
without a new `container apply`. If the site has IPv6 networks that a name must not reach,
filter them at the router first ([Limits](#limits)).

Nothing has to be done before a rollback to one from before:

- **The agent:** when it takes a pinned datapath over, the datapath stops believing the AAAA
  records at the agent's first sync, and the open connections to IPv6 addresses learned from
  them end. Neither `container diff` nor its log says that names are reachable over IPv4 only.
- **The `netdp.o`:** the same connections end when it is loaded. The agent then logs `names
  are reachable over IPv4 only`, if a container declares names at that time.
