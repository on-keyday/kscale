# Opening a peer port to a group of containers

`peer_ports` names each caller, so another caller means another change to the container
it calls. With a group the caller declares that it is in:

```
container apply --name api --node workload/n1 ... --network pod --peer_ports '["tcp:8080:group:workers"]'
container apply --name worker-1 --node workload/n1 ... --network pod --peer_groups '["workers"]'
container apply --name worker-2 --node workload/n2 ... --network pod --peer_groups '["workers"]'
```

Both workers reach `api` at `169.254.1.1:8080`, and so does every container that joins
later. `api` is not applied again, and no container is recreated. A container that leaves
the group, or is deleted, no longer gets in; its open connections are cut.

## What to know

- **Joining a group is getting access** to every port opened to it. A group has no owner
  and no declaration of its own: whoever may `container apply` may put a container into
  any group. Today only the `admin` role may. A policy that gives `apply` to others has to
  limit `$env.args.peer_groups` as well as the name.
- **On each node a port has one owner.** All pods dial the same address, so a caller
  cannot tell `api1` on one node from `api2` on another if both open port 8080 to it, and
  no container on its node could then reach either. `container apply` refuses the
  declaration that would lead to this, through a group or by name, also while the nodes
  are not connected (no `pod_subnet`). Give the two different ports. If each node is to have an
  `api` for its own callers only, give each node its own group too.
- **A misspelt group lets nobody in.** `container get` says so in `drift`:
  `api peer_ports: no other container has "wokers" in its peer_groups`. A misspelt name on
  the caller's side shows only as its dropped packets (`container drops`).
- **`container apply` of a caller reports on the caller's node only** (`pushed_to`,
  `pending_on`). The node of the container it calls has to get the change too; if that
  node is not connected, the caller gets in once it is.
- Entries for groups and for containers can be mixed. The members of a group do not
  reach each other through it.
- Between nodes it works under the same conditions as with a name
  ([peer-ports-across-nodes.md](peer-ports-across-nodes.md)). There, a caller that runs
  on several nodes (`workload/*`) reaches only what runs on its own node.

## Limits

- A container is in at most 8 groups. A group's name is a lowercase DNS label.
- A container has at most 64 `peer_ports`, where a group counts once. With the members in
  place of the groups they may come to 1024 (port, caller) pairs. `container apply`
  refuses the caller that would be one too many.
- A node's datapath holds 8192 such pairs. A container whose pairs do not fit gets none
  of them, and the agent logs it. On a node that is almost full, a new member of a group
  can cause this, also for a container that has nothing to do with the group: they are
  taken in the order of their names, and those of other nodes last. `container apply`
  does not check this.
- No port ranges.

## Update the agents first

- A node with an older agent is not sent a container that opens a port to a group, and
  removes it if it runs there. `container apply` says so. Callers run on any agent.
- A caller on another node whose agent is older is left out, with the reason in the
  control plane's log (`peer_ports across nodes left out`).
- An older `cli` or `katui` does not send `peer_groups`: applying a caller with it takes
  the caller out of its groups.
- Before going back to an older agent, take the group entries out of the declarations.
  It does not read the node's record of them, so after a reboot without the control
  plane the node runs none of its containers until it is connected.
