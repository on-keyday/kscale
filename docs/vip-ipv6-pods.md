# IPv6 VIP to pod-network containers

A pod-network container's `ports` answer on the IPv6 VIP as well as on the IPv4
one. Nothing is declared per container: apply the IPv6 VIP (`vip apply --vip
2001:db8::10`) beside the IPv4 one.

The container sees an IPv6 connection, with the client's own IPv6 address as its
source. So its program has to listen on IPv6 (`[::]:8080`): one that listens on
`0.0.0.0` only refuses connections to the IPv6 VIP. While such programs run, do
not apply an IPv6 VIP, or do not publish it in DNS.

**Who can reach it.** Once an IPv6 VIP is applied, every port in `ports` whose
program listens on IPv6 is open to every IPv6 client the l4lb gets packets from.
A source limit on an `open_port` (`tcp:8080@203.0.113.5`) is an IPv4 rule on the
router and does not apply. Turn on the IPv6 VIP's `port_filter`, so that only
declared ports pass, and limit sources for IPv6 at the router or in the program.
A port declared only with a source limit is then closed on the IPv6 VIP.

## How it works

The CNI plugin gives each pod an IPv6 address beside its IPv4 one: a fixed unique
local prefix (`fd29:f031:e77e::/96`) followed by the IPv4 address. It is seen only
inside the pod and by the datapath. The l4lb sends IPv6 to the node in IPv4
(protocol 41); netdp strips that header, puts the pod's address in place of the
VIP, and puts the VIP back in the replies, which go straight to the client. When
a TCP reply is too big for a link on the way, the router's ICMPv6 Packet Too Big
goes to the VIP; the l4lb and netdp pass it on to the pod in the same way, and the
pod sends smaller segments (`ksdk_workload_netdp_in_vip_icmp_total` counts these).

## Limits

- Every new pod has the IPv6 address, with or without an IPv6 VIP. It is for these
  replies and for the IPv6 destinations in `egress` ([egress-ipv6.md](egress-ipv6.md)).
  `peer_ports` and `local_ports` are IPv4, and everything else a pod sends over IPv6 is
  dropped without an answer. A program that dials another IPv6 address therefore waits until it
  times out; before pods had an IPv6 address, it failed at once. For a name with
  addresses of both families, programs that follow RFC 6724 dial IPv4 first.
- Path MTU discovery works for TCP only: a UDP program behind the VIP is not told
  that a reply was too big for the path, as on the IPv4 VIP ([path-mtu.md](path-mtu.md)).
- IPv6 packets with extension headers, fragments included, do not reach a pod: the
  l4lb drops them (`ksdk_l4lb_ebpf_non_supported_proto_packet_total` counts these).
- One IPv6 VIP per node, as for IPv4: the last one applied.

## When the IPv6 VIP does not reach a container

A pod gets its IPv6 address when it is made. **Containers from before the update
have none until they are made again.** Until then, connections to the IPv6 VIP are
left to the node, which refuses or drops them; the IPv4 VIP is not affected.

| what to look at | meaning |
|---|---|
| `ksdk_workload_netdp_in_no_pod_ip6_total` grows | the pod has no IPv6 address: it is older than the update, or the plugin could not set it (the plugin's message in containerd's log says why, for example IPv6 off in the kernel) |
| "built before IPv6 VIPs" in the agent's log | the loaded `netdp.o` is older than this feature |
| connections are refused, the counter does not grow | the program does not listen on IPv6 |
| `withheld_from` in `vip get` names the node | its agent is too old to be sent an IPv6 VIP; update every agent of the node |

The node needs an IPv6 route to the clients on the bound interface. Update the
CNI plugin, the agent and `netdp.o`, in any order; IPv6 works once all three are
new and the container has been made again.

Before going back to an older agent, delete the IPv6 VIP: an older agent refuses
it, and if the node then reboots while the control plane is out of reach, it
stops there and does not restore the IPv4 VIP's datapath either.
