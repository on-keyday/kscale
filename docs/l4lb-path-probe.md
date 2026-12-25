# Path probes from the l4lb fronts

The control plane makes a node a destination of the l4lb because its agent is connected
and reports. That does not say that what a front encapsulates arrives there. So each
front, while its balancer runs, probes every popcache destination once a second and
reports the result. Nothing acts on it: a destination that does not answer still gets its
flows.

A probe is a frame like those the balancer forwards: IPIP with the same MAC addresses and
outer header, as large as the MTU allows, around an ICMP echo request from the front to
the IPv4 VIP. The node's kernel takes it out of the tunnel and answers from the VIP,
straight to the front. Nothing listens for probes on the node, and its agents need no
update.

`stats` of the l4lb node has an entry per destination in `path_probes`; `/metrics` has the
same as `ksdk_l4lb_path_probe_*`, with the label `dest`. `stats` leaves out a field that
is 0: an entry without `loss` has lost nothing.

| field | |
|---|---|
| `state` | `reachable`; `unreachable` after 3 probes lost in a row; `unknown` before either |
| `probe_rtt` | mean of the last 60 probes, in ns, as the agent sees it |
| `loss` | lost part of the last 60 probes, 0 to 1 |
| `sent_total`, `lost_total` | since the agent began to probe the destination; one that could not be sent counts as lost |
| `last_success` | Unix time; 0: never since then |

`path_probe_error` says why nothing is probed, or why a probe could not be sent.

## An unreachable destination

If `path_probe_error` is set, start there: the front may not have been able to send.
Otherwise the way to the node, the decapsulation or the way back is broken; the probe does not say
which. Look on the node for:

- the front's tunnel (`ip -d link show type ipip`), up and with `rp_filter` 0, also in
  `net.ipv4.conf.all`;
- the VIP on `lo`;
- the MTU of its interface, and of the switch between. Every probe has the full size, so
  small packets, and with them many clients, can still get through;
- if `last_success` is 0, whether it answers echo requests at all
  (`net.ipv4.icmp_echo_ignore_all`, a firewall). Clients may be served nevertheless.

On the front, `rp_filter` without a route back to the VIP on the l4lb interface (no
default route there) also loses the answers: the node looks the front up with an ARP
request that comes from the VIP, and the front drops it. Clients are not affected. For the
same reason a front that has the VIP on an interface of its own does not probe, and says
so in `path_probe_error`.

## What is not probed

- the front's XDP program and its `XDP_TX`: the agent sends the probes itself, on the same
  interface. If the front forwards nothing, its destinations are still `reachable`;
- the IPv6 VIP (`sit` tunnels);
- the members of an `l4_route` or a `net_service` that are not popcache destinations;
- whether a service listens on the node, and the way from the node to the clients.

## In the balancer's own numbers

The answers pass the front's XDP program on their way in, one a second and destination. It
counts them in `path_probe_reply_total` (`ksdk_l4lb_ebpf_path_probe_reply_total`), late
ones too, and leaves them out of the packets per source (`ksdk_l4lb_ebpf_src_ip_map`). The
totals over all packets have them: `rx_hook_call_count`, `rx_byte_total`,
`no_vip_match_total` and the packet sizes. The `icmp_*` counters, of ICMP to the VIP, do
not.

So a row of the packets per source with the VIP as its source is not a probe: somebody
forges the address, or a node that has the VIP sends from it to the front. The program
knows an answer by the first 8 bytes of its data, which the agent draws at random when it
starts; who does not see the probes cannot forge one. Two cases do put answers into such a
row: a balancer object from before `path_probe_tag_map` (the agent's log says so when it
loads it), and an answer that arrives while an agent restarts.

## Privilege

The agent needs `CAP_NET_RAW` for the packet socket. Without it the balancer works as
before and `path_probe_error` says so.
