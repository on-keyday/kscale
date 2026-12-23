# Egress that stops when the control plane is out of reach

A workload node keeps running what the control plane declared last, also while it
cannot reach the control plane or its agent does not run. For `egress` this means that
an entry you take away stays in force on such a node until it is back. `egress_max_age`
puts a limit on that, per container:

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 --network pod \
  --egress '["tcp:203.0.113.0/24:443"]' --egress_max_age 600
```

The value is in seconds, 60 to 604800 (7 days). 0, the default, is no limit: the egress
goes on as long as the node does.

## What it does

- The control plane confirms the declarations to each connected node every 15 seconds.
  When the last confirmation is older than `egress_max_age`, the container's egress
  stops: new connections and open ones, by address and by DNS name.
- The next confirmation opens it again. A connection that was open may go on, if
  neither end has given up on it: the remote end gets a reset if it sent something
  meanwhile.
- The datapath itself checks the age. With `--netdp-pin-dir` the egress stops also when
  the agent is dead.
- Only `egress` stops. The container keeps running, and its `ports`, `peer_ports` and
  `local_ports` work as before.
- A node is confirmed only for the declarations its datapath has. A push that was lost
  on the way is sent again at the next confirmation. While the agent is still
  applying a push that changes something on the node, the node is not confirmed.

So an egress entry taken away, or a container deleted, has no egress on any node after
`egress_max_age`, plus the time a message may be on its way: about half a minute, after
which a connection that does not answer is closed. The agent counts from when it reads the
confirmation: one that it had not read yet when the node was suspended, or the agent
frozen, may count from when they go on.

## Choosing a value

It is also how long the control plane may be down before the container loses its
egress. Take a value longer than a restart or an upgrade of the control plane, and set it
only on containers for which cutting off a working one is better than letting a revoked
one go on.

Take it longer than a push takes on that node as well. The agent stops the containers
that a push replaces one after another, each for up to its `stop_timeout`: with a
`stop_timeout` of 90 on one container, `egress_max_age` 60 on another one cuts the egress
of the second whenever the first is replaced. In the same way, a push that changes
something on a node whose container runtime does not answer leaves the node unconfirmed
until the runtime answers again.

After a reboot of the node, the container has no egress until the control plane has
confirmed it, whatever the value: the node cannot tell how long it was off. The same goes
for a restart of the agent without `--netdp-pin-dir`. With it, the restarted agent takes
the first confirmation once the container runtime has answered it.

## How to see it

- `ksdk_workload_netdp_confirmed_timestamp`: when the control plane last confirmed the
  declarations that the node's datapath runs with, in Unix seconds, for every node, whether
  a container has a limit or not. 0: not yet.
- `ksdk_workload_netdp_out_egress_lapsed_total`: packets dropped for this reason.
  `container drops` lists them as `out_egress_lapsed` ([pod-drops.md](pod-drops.md)).

The metrics come through the control plane, so they show the age of a node that is
connected but not confirmed. A node that is cut off shows as not connected.

## Update first

Update the agents and load the new `netdp.o` before declaring it. An older agent is not
sent the container. On an older `netdp.o` the container gets no egress, and a new one
does not start. The other containers go on, but if the agent then restarts while the
control plane is away, `peer_ports` between nodes stop on that node until it is back.

Before going back to an older agent, take `egress_max_age` out of the declarations and
wait for `container apply` to finish. The older agent does not renew the confirmation in a
pinned datapath that it takes over, nor remove a limit from it: a pod IP that still has
one there loses its egress, also when another container gets the IP.
