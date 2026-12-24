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
  takes from it while there is some.
- At most 4096 sessions in all, and 1024 to one remote endpoint (address, port, protocol).

The datapath checks the first three for every new session. The limit for one endpoint is
checked every `--converge-interval` (30 s); a container beyond it opens no new session at
all until it is below again. Room that ended sessions leave is free after the next check too.

When there is no room, new connections are dropped with the reason `out_egress_full`
([pod-drops.md](pod-drops.md)). Open ones go on.

While the agent is down or its checks fail, ended sessions leave no room. After 5 minutes
without a check the containers' own room is not kept any more either: all take from the
table, first come, first served, until the next check.

When a container is added, the own room of the others shrinks, but sessions they have by
then stay. On a node whose table is nearly full, the new one gets all of its room only when
some of those are over.

Toward one remote endpoint the node has 4536 source ports for all its containers together.
They are not shared out: five containers with 1024 sessions each to one endpoint use them up.

## Metrics

As of the last check (0 before the first; `egress_shared` is 0 of 0 with a datapath object
from before it), in `ksdk_workload_netdp_...`, each with `..._capacity`:

| metric | |
|---|---|
| `egress_sessions` | sessions in the table |
| `egress_shared` | sessions beyond the containers' own room |
| `egress_remote_ports` | ports in use toward the remote endpoint with the most |

`ksdk_workload_container_egress_sessions{container}` is whose they are (no
series until the agent knows the node's containers after its start):

    topk(5, ksdk_workload_container_egress_sessions)

nodewatch reports a node from 80 % of any of the three on, again from 95 %, and as resolved
below 70 %.
