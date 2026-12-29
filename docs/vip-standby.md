# More than one VIP of an address family

A node (l4lb, net, workload, router) holds one IPv4 and one IPv6 VIP. Of several declared
ones of a family, the nodes are given the one that was declared first; the others are on
standby.

- **Adding a VIP changes nothing for the one in use.** One on standby is served by no node,
  and the public name does not resolve to it. `vip apply` succeeds all the same.
- **To see which are on standby:** `vip get` and `vip list` give the reason in
  `dns_withheld`, for an IPv6 VIP too. nodewatch does not report them as applied on no node.
- **To replace a VIP,** apply the new one, then delete the old one. The delete moves the nodes
  and the public name to the new one, and fails if a node refuses it (the old one is deleted
  all the same). Give the new one the same `port_filter` and `icmp_echo` as the old: they
  belong to the VIP. The ACLs on a router node's device do not follow by themselves: they
  name the old VIP until an `open_port` changes or the router agent reconnects, so restart
  that agent. Clients that have the old address from DNS fail until
  its TTL is over: 1 minute (built-in), 5 minutes (Cloudflare).
- **Applying a VIP again does not change its place.** To make another VIP the one in use
  without giving up the first, delete the first and apply it again: it is then last.
- **The control plane does not look at whether a VIP is reached.** The public name resolves
  to the VIP in use also when no l4lb is up: there is no other address that a node takes.
  The nameservers, their addresses, the SOA and the ACME challenge do not depend on the VIPs.
- **The order outlives a restart of the control plane.** For VIPs declared before this
  behaviour, see [version-skew.md](version-skew.md).
