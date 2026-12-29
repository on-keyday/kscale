# Replies too big for a link on the way to the client

Replies from a VIP go from the node straight to the client. If a link on the way has a
smaller MTU than the node's interface (a tunnel, a mobile network), its router drops what
does not fit and tells the VIP so, by ICMP Fragmentation Needed or ICMPv6 Packet Too Big.

## TCP

1. The error arrives at an l4lb front, which passes it on to the node that has the
   connection (and netdp to the pod). The connection goes on with smaller segments at once.
2. If the error does not get there, the node finds the size itself (RFC 4821, Linux'
   `tcp_mtu_probing=1`): once retransmissions stay unanswered for some seconds, the
   connection goes on with segments of 1024 bytes and tries larger ones later.

The error does not get there when

- something on the way drops ICMP;
- a source block covers the router;
- the router's error reaches another front than the connection does, **and** the pool of
  the port's `l4_route` changed since the connection opened. All fronts hash a flow to the
  same member, so without such a change any front passes the error on correctly. Only the
  front that carries the connection remembers a member from before the change.

netagent turns `tcp_mtu_probing` on when the node gets a VIP, and the CNI plugin in each
new pod. A pod does not take this setting from its node, so setting it on the node alone
does nothing for pods. A pod made before the update has it once it is made again.

The price: a connection that times out for another reason, such as a client without
coverage for a while, also goes on with smaller segments for some time. Every further
timeout halves them, by default down to 48 bytes; so `tcp_mtu_probe_floor` is set to 512.

On a node, the settings are for all of its TCP connections (ssh, popcache to the origin),
not only those to the VIP. They stay when the VIP is removed or netagent is downgraded,
until someone sets them back or the node reboots.

Both settings are changed only from the kernel's defaults (0 and 48): a `tcp_mtu_probing`
of 2 (always probe) or another floor stays. A node cannot be kept at 0, by hand or in
`sysctl.d`: netagent sets 1 again when the VIP is next sent to it, for example when it
restarts.

## QUIC and other UDP

Errors about UDP are dropped at the front (`ksdk_l4lb_ebpf_frag_needed_drop_total` counts
them, with other refused ones).

- **popcache's HTTP/3 has no use for them.** It never sends datagrams of more than 1200
  bytes, which every path for QUIC has to carry. quic-go could find by probes that a path
  carries larger ones (RFC 8899), but does not notice when the path stops carrying them. The
  connection then stalled for 30 seconds, and without end if the client kept sending. The
  price of 1200 bytes instead of up to 1452: about a fifth more packets, and about 10% more
  CPU time of the server for the same bytes (measured on loopback, with segmentation
  offload).
- **They would do harm.** An error about UDP quotes nothing that a forger does not know, and
  the kernel applies the smaller MTU to everything it sends to that client, TCP included.
- **Another UDP program behind an `l4_route`** has to keep its datagrams small enough by
  itself: 1232 bytes fit the least IPv6 MTU, 1280.
