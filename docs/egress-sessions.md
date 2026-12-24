# How many connections containers can have to the outside

Every connection (or UDP exchange) that a pod-network container starts to the outside is a
session in a table of its node. The table holds 65536 sessions, for all containers of the
node. A session stays for a while after its last packet: TCP 2 h 4 min while it is open and
4 min once closed, UDP 5 min (2 min without an answer).

What a container can have:

- **Its own room**, which no other container can take: the table's size divided by twice
  the number of containers with `egress` on the node, at most 4096. With up to 7 containers
  that is 4096 each, with 20 about 1600, with 100 about 320.
- **The shared part**: the rest of the table. A container that needs more than its own room
  takes from it while there is some, but between two checks of the agent no more than it
  leaves there: half of what was free if it is the only one to take, a third each if two do. A
  container that alone has `egress` on its node may take all. The shared part has at least
  32256 sessions.
- At most 4096 sessions in all, and 1024 to one remote endpoint (address, port, protocol), as
  of the agent's last check. Between two checks a container can go beyond both.

The datapath checks the first two for every new session. The agent checks the 4096 and the
1024 every `--converge-interval` (30 s), by the sessions that are not over; a container
beyond one of them opens no new session at all until a check finds it below again, so not
while the agent is down.

So one container can take half of what is free of the shared part between two checks, up to
28160 sessions. The check takes none of them away: they stay until they are over (4 min for TCP
that nobody answers, 2 h 4 min after its last packet for TCP that stays open). But a container
with more than 4096 gets no more, and the others have the other half besides their own room.
When several containers do this at once or one after the other, less is left, in the end only the
own room of each.

When there is no room, new connections are dropped with the reason `out_egress_full`
([pod-drops.md](pod-drops.md)). Open ones go on.

Room that ended sessions leave is free only after the agent's next check. So a container can
be refused although fewer of its sessions are open than its own room holds, but only when
it opened more since the last check than was left of its own room, and has had its part of what
was free of the shared part too. With all of the shared part free at the last check, one
container must open more than 16128 sessions beyond its own room for that: 537 a second for
30 s (358 a second each if two do). When the shared part is nearly full, a container that is at
its own room waits up to 30 s for the place of a session that ended.

While the agent is down or its checks fail, the same goes on for up to 5 minutes: 53 new
sessions a second beyond the own room are possible for one container for all of that time if the
shared part was free, 26 if half of it was, and faster ones are refused from when its part is
used up. After 5 minutes
without a check no room is kept for anyone: all that the last check did not stop take from the
table, first come, first served, until it is full or the agent checks again.

When a container is added, the own room of the others shrinks, but sessions they have by
then stay. On a node whose table is nearly full, the new one gets all of its room only when
some of those are over.

## Many connections to one remote endpoint

Toward one remote endpoint (address, port, protocol) the node has 4536 source ports, so as
many sessions. They are shared out as well:

- **Ports of its own** for each container with `egress`, the same ones toward every endpoint:

  | containers with `egress` | 1-2 | 3-4 | 5-8 | 9-16 | 17-32 | 33-64 | 65-128 |
  |---|---|---|---|---|---|---|---|
  | ports each | 1024 | 567 | 283 | 141 | 70 | 35 | 17 |

- **The other ports**, at least 2268, are for all, first come, first served.

The datapath checks this for every new session, also while the agent is down. So a container that opens as many
sessions as it can to one endpoint takes the ports for all toward it, and the others still have
their own.

A new session tries 8 ports in a row of each of the two, from a random one on. When nearly all of
them are in use it can miss a free one; its packet is then dropped as `out_egress_full`, and the
next one (TCP sends its `SYN` again) tries others.

When containers are added or removed, the ports of the others can change. Open sessions keep the
port they have, so some of a container's own ports can be in use by others until those sessions
are over. This includes the sessions of a container that was removed, and those from before the
node's datapath object shared the ports out.

## The node's own connections

The source ports are 61000-65535. By default Linux gives the node's own sockets ports up
to 60999. If the node's `net.ipv4.ip_local_port_range` goes beyond that, a socket of the node
and a container could have the same port toward the same remote endpoint, and the answers to
the node's socket would go to the container.

So on such a node, while a container there has `egress`, the agent adds 61000-65535 to
`net.ipv4.ip_local_reserved_ports`: the kernel no longer chooses these ports for the node. What
others reserved there stays. The agent looks again at every check, since settings applied
later (`sysctl --system`) replace the list. It never takes the ports out again; a reboot does.

Not covered:

- a program on the node that binds one of these ports by its number,
- sockets that had such a port before the agent reserved them.

The agent reserves nothing, and nodewatch reports the node, when

- it may not write the setting. It needs `CAP_NET_ADMIN`, not root, and a writable
  `/proc/sys` (systemd's `ProtectKernelTunables` makes it read-only). Then set
  `net.ipv4.ip_local_reserved_ports` on the node, with what is already reserved there: it is one
  list, and a new value replaces the old one.
- fewer than 1024 ports would be left for the node itself. Then widen
  `net.ipv4.ip_local_port_range` downwards.

It also reports the node, with all 4536 ports, when the agent cannot read the two settings.

The agent's log says which (`the node's own sockets can get ports of the egress SNAT`).

## Metrics

As of the last check (0 before the first; `egress_shared` is 0 of 0 with a datapath object
from before it), in `ksdk_workload_netdp_...`, each with `..._capacity`:

| metric | |
|---|---|
| `egress_sessions` | sessions in the table |
| `egress_shared` | sessions beyond the containers' own room |
| `egress_remote_ports` | ports for all containers in use toward the remote endpoint with the most (of all 4536 with a datapath object that does not share them out) |

`ksdk_workload_container_egress_sessions{container}` is whose they are (no
series until the agent knows the node's containers after its start):

    topk(5, ksdk_workload_container_egress_sessions)

A container that opens very many sessions between two checks is refused once it has its part of
what was free, so with `egress_shared` well below its capacity: `out_egress_full` shows that.

nodewatch reports a node from 80 % of any of the three on, as worse from 95 %, and as resolved
below 70 %. It does not say again that it got worse unless it was below 90 % in between.

`ksdk_workload_netdp_egress_ports_unreserved` is how many of the SNAT ports the node's own
sockets can still get ([above](#the-nodes-own-connections)). nodewatch reports a node where it
is not 0.
