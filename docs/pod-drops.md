# What the pod network dropped

The datapath of a workload node drops what a pod-network container sends unless its
declaration allows it. To see which packets those were:

    cli --resource container --op drops [--name <container>] [--node <node>]

One line for each kind of packet, each node's latest first:

    node1.workload.dp.system.example web: out_denied tcp 10.200.0.2:40312 to 203.0.113.7:443 packets=12 first=2026-01-01T10:00:00Z last=2026-01-01T10:03:10Z flags=SYN

Packets with the same container, reason, source address, destination address,
protocol and destination port share a line. The source port and the TCP flags are
those of the last one. `?` in place of the container: the node does not know whose
it was. Times are the node's.

Only the admin role may call it: it tells whom a container tries to talk to.

## Reasons

The reason is the name of the datapath's counter for it. The totals are in the node's
metrics, as `ksdk_workload_netdp_<reason>_total`.

| reason | what it means | what to look at |
|---|---|---|
| `out_denied` | the container may not send this | `flags=SYN` or udp to an address it should reach: a missing `egress` entry ([egress-by-name.md](egress-by-name.md) for names). To 169.254.1.1: the other container's `peer_ports`. A source that is not the pod's: the container forges it. TCP without `SYN`: a connection whose session is over |
| `out_no_flow` | an answer from one of its `ports` or `peer_ports` to a client that has not been heard of lately, or to a container made again since then under the same address | normal now and then, after a client went away |
| `out_egress_expired` | a new connection to an address of a declared name whose DNS TTL has passed | the container keeps an old address: it must look the name up again |
| `out_egress_lapsed` | allowed, but the control plane last confirmed the declarations longer ago than the container's `egress_max_age` | whether the node is connected, and its last push ([egress-max-age.md](egress-max-age.md)) |
| `out_egress_full` | allowed, but there is no room for another session of the container, or no port is free. Now and then a single packet of a connection that was idle for as long as its session lasts: another pod was taking its port at that moment | what opens so many connections, here or in the node's other containers ([egress-sessions.md](egress-sessions.md)) |
| `xpeer_in_denied` | a packet from another node to a pod here that no `peer_ports` entry allows | the `peer_ports` of the container; the line has the sender's address |
| `in_err`, `out_err` | the datapath failed to rewrite the packet, or (`in_err`) had no memory to read its headers | the node's free memory; otherwise a bug: the addresses may be half rewritten |

A datapath object newer than the agent can have others, shown as `reason_<n>`.

ICMP and other protocols are dropped too, over IPv6 as well. A
container with an IPv6 address may show a few `icmpv6` or `proto-0` (IPv6 options) lines to
`ff02::` addresses from its own kernel. They do no harm.

## What is not shown

- Lines whose last packet is more than about an hour old.
- More than 128 lines for one pod at a time. A pod that scans fills its own share and no
  other pod's. What comes in from other nodes (`xpeer_in_denied`, `in_err`) has one
  share for all pods of the node, so there one sender can crowd out the others. At
  each converge (30 seconds unless `--converge-interval` says otherwise) the agent removes
  the older half of a full share, so that new destinations show up. The node's last
  line says how many packets are not listed for either reason. The metric
  `ksdk_workload_netdp_drop_unrecorded_total` counts only those for which the share was full.
- What is dropped while no datapath object is loaded, or by the node's own
  firewall or routing. IPIP and traffic to the VIP that the datapath leaves to the
  node's kernel is not a drop of the datapath.

The list outlives a restart of the agent and a new datapath object, but not a reboot.
After a restart, `?` stands for a pod that is already gone, and for the receiver of what
came in from another node before it. A node whose datapath object
was built before this has an `ERROR` line that says so.
