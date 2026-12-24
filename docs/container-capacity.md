# Do the declared containers fit into the node?

The control plane compares the sum of the limits of the containers declared on a
workload node (`memory_limit_bytes`, `cpu_limit_millicores`) with what the node has
for containers: its capacity, which the agent reports, less a declared reserve.

It warns and does not refuse. A limit is a ceiling that most containers never reach,
so a sum above the capacity can be what you want. It means that the containers can
run the node out of memory if they all use what they may. No container is stopped or
withheld because of it.

## Reading it

`cli --resource node --op get --common_name <node>.workload.dp.system.<domain>`
(and `--op list`):

| field | meaning |
|---|---|
| `memory_capacity_bytes`, `cpu_capacity_millicores` | what the node has. Absent: unknown (not connected, no stat sent yet, or the agent could not read it or predates the report) |
| `memory_reserved_bytes`, `cpu_reserved_millicores` | what is not for containers (below). Absent: nothing is reserved |
| `memory_declared_bytes`, `cpu_declared_millicores` | the sum of the limits of the containers declared on the node, running or not |
| `containers_declared` | how many containers those are |
| `containers_without_memory_limit`, `containers_without_cpu_limit` | how many of them have no limit. **They are not in the sum**, and may use all the node has |
| `over_capacity` | one line for each of memory and cpu whose sum is more than the capacity less the reserve |

`container --op apply` answers with the same lines in `capacity_notes`, for each node
the container targets, and names the nodes it could not check. `cli --apply` prints
them below the entry. They describe the node after the apply, so an apply that lowers
a limit still gets one if the sum stays too high. An apply that fails (a push that did
not go through, a withheld container) answers with its error only; look at the node.

**No note does not mean that the containers fit.** One without a limit is not counted,
and applying it is not noted: look at `containers_without_memory_limit`.

`container diff` does not show it: a node with too much declared runs what is declared.

A sum of CPU limits above the capacity makes the containers share the CPU when all
want it. Memory cannot be shared like that: the kernel kills processes.

## Reserving a part of the node

A node also runs the system, the kscale agents, and perhaps VMs and other services.
Without a reserve the sum is compared with all of the node's memory, which is too
much. Declare what the rest needs with the node:

    - resource: expected-node
      common_name: <node>.workload.dp.system.<domain>
      dp_type: workload
      memory_reserved_bytes: 4294967296
      cpu_reserved_millicores: 1000

**An apply of the node without these fields sets them to 0.** Whatever declares the node
again (a document, a deploy playbook) has to give them each time. The reserve is only used in the comparison: nothing holds the other
services to it.

## When the node runs out of memory

The kernel kills a process of a container first, the largest one. Every container is
created with `oom_score_adj` 1000, the maximum, so its processes go before any process
at 0, as the kscale agents are, whatever their size. This also holds when it is another
service of the node that uses up the memory: give such a service a limit of its own
(systemd's `MemoryMax=`). A container's memory limit does not protect it here.

Two consequences for what runs in a container:

- A program cannot rank its own children. The GitHub Actions runner, for one, gives its
  jobs the score 500 so that they are killed before it; that write now fails, and the
  larger process is killed first.
- With `capabilities: ["SYS_RESOURCE"]` a program can lower its own score.

A container that an older agent created keeps the score it has until it is recreated:
0 if it was created with limits, else about that of the container runtime. The upgrade
of the agent recreates none. `oom_score_adj` in [container-usage.md](container-usage.md)
shows which ones those are. A restart after an exit gives a container the score, and so
does a change of its `image` or `env`, or to delete it and apply it again. A change of
its limits, `egress`, `peer_ports` or `local_ports` does not: those are applied without recreating it.

What the containers really use is in [container-usage.md](container-usage.md). The number of
processes is not compared with the node's either: [container-pids-limit.md](container-pids-limit.md).
