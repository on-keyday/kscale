# Egress by DNS name

A pod-network container starts connections only to what its `egress` declares.
A destination can be a DNS name instead of an IPv4 address or CIDR, for services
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
the pod. If the question is an A question for a declared name, the pod may open
connections to the addresses in the answer, from before the answer reaches it.

- **For how long:** the lowest TTL in the answer up to that address, at least 1
  minute and at most 24 hours. After that, new connections are dropped until the
  pod looks the name up again. An open TCP connection goes on, and so does UDP
  from a source port the address has answered, for as long as the pod keeps
  sending (a pause of 5 minutes ends it).
- **Removing the entry**, or the `dns:` server that gave the address, also cuts
  the open connections. A wildcard that also covers a removed name allows its
  addresses again from the pod's next lookup.
- **Never opened by name:** private, loopback, link-local, multicast and reserved
  ranges, the node, its pods and the l4lb fronts, whatever the name answers. For a
  private destination, declare its address.
- **At most 1024** addresses per pod, counted once for each proto and port. Beyond
  that, new ones are not opened until old ones expire.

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
  can point to them.
- Not learned: answers over TCP (a client falls back to it when the UDP answer is
  too long), DNS over TLS or HTTPS, AAAA records, and a name more than 32 labels
  below the declared one. An answer in IP fragments does not reach the pod.
- A program that keeps an address longer than its TTL and then opens a new
  connection is refused.

## When a name is not reachable

Counters of the node (`ksdk_workload_netdp_*`):

| counter | meaning when it grows |
|---|---|
| `dns_learned_total` | addresses are learned; if it does not grow, the container asks another server, asks over TCP, or asks for another name |
| `dns_refused_total` | the name answers with an address that is never opened by name |
| `dns_full_total` | the pod's 1024 or the node's 32768 are used up |
| `out_egress_expired_total` | the program uses an address past its TTL |

Update the agents and load the new `netdp.o` before declaring a name. An older
agent refuses the container, and on an older `netdp.o` the agent logs that nothing
is reachable by name. Before going back to an older agent, take the names out of
the declarations: it would leave what was learned in a `netdp.o` it takes over.
