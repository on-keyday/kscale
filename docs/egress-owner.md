# Whose traffic left from a node's address and port

What a pod-network container sends to the outside (its `egress`) leaves from the
node's address and a port of the node's SNAT range. When someone reports traffic from
there, this says which container sent it:

    cli --resource container --op egress_owner --source 192.0.2.9:61234 --at 2026-01-01T10:00:00Z [--within 1m] [--remote 203.0.113.7:443] [--node <node>]

    node1.workload.dp.system.example web: tcp 192.0.2.9:61234 to 203.0.113.7:443 pod=10.200.0.2:40312 sandbox=0f3a... first=2026-01-01T09:58:10Z last=2026-01-01T10:03:10Z

- `--source`: the node's own address and the source port, for IPv6 `[2001:db8::9]:61234`. If a router between the node and
  the internet translates addresses too, the reporter sees the router's: look the port up
  there first.
- `--at`: RFC 3339, with a zone. `--within`: how far apart the two clocks may be (1m).
- `--remote`: who received it, `ip` or `ip:port`. Give it if you can: two containers can
  have the same port at the same time for different destinations.

`last` is when the container last sent, to about a second. `open`: the session is not over.
`moved`: it had another port at first, and `first` is when it began on that one. When it went
to the port shown is not known, so near `first` it may not be the one you look for.

`first=?`: it began under a datapath object from before this record, at a time the node does not
know. Such a session is in the answer for every `--at` before its `last`, also for a time at which
it did not exist yet: take it as a candidate, not as the answer. They end with the sessions
that were open when the object was replaced.

`?` in place of the container: the node does not know whose it was. That is so for the sessions
of pods that came and went while an agent ran that kept no record.

Only the admin role may call it: it tells whom a container talked to.

## "Nobody" and "not known"

`no container sent from ... in that time` is said only when nothing is known to be missing.
Otherwise there are lines with `UNKNOWN`:

| line | what happened |
|---|---|
| `the record begins at T` | sessions before T are too old (`--egress-log-keep`), or from before the node kept a record |
| `<container>: sessions that ended before T were removed to make room` | the container had the most sessions when the record was full (`--egress-log-max-bytes`) |
| `sessions from T1 to T2 may be missing (N known to be)` | the node restarted, which loses the sessions that were not over; an agent ran that kept no record; or the disk could not be written. When the agent also ends before it can write again (it waits 5 s for the disk, but not when it is killed), N is 0: how many is lost, not that there are some |
| `<container>: had a session to R ... on another port before` | the session expired, another one took its port, and it began again before the agent saw that |
| `a part of the record cannot be read` | a damaged file |

`no node that answered is known to have sent from ...`: no connected workload node has had
the address. A node that is not connected is not asked. `ERROR`: the node could not answer, for
example because its agent is older.

One loss is not seen. When a datapath object is loaded on a node that had none (the first ever,
or after an unload) and the node loses power before the disk has the note of that, the
sessions in between are missing without a line.

`ksdk_workload_netdp_egress_unrecorded_total` counts the sessions known to be missing.

## Where it is kept

The datapath's session table holds the sessions that are not over, and it outlives a restart
of the agent (`--netdp-pin-dir`). The agent writes a session that is over to `<data>/egress_log`
(`--egress-log-dir`): about 150 bytes, with the destination. The pods' network does not wait
for the disk: up to 131072 sessions wait for it in the agent's memory, where `egress_owner`
finds them too. When the files exceed 256 MiB, the oldest of the container with the most go, so
a container that opens many sessions pushes out its own. All go after about 30 days.
`--egress-log-dir none` keeps no record.

Not recorded: what leaves from the VIP (an answer to a client), what goes to another
container, and containers on the host network, which use the node's own ports.
