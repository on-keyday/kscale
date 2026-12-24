# A limit on the processes of a container

A program that forks without end, or leaks threads, uses up the node's process IDs.
Then nothing on the node can start a process: not the kscale agents, not ssh.
`memory_limit_bytes` does not prevent it when each process is small. `pids_limit` does,
per container:

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 --pids_limit 2048
```

The value is 64 to 4194303 and counts threads as well as processes. 0, the default,
declares no limit.

## What it does

- At the limit, a new process or thread in the container fails with `EAGAIN`
  ("Resource temporarily unavailable"). Nothing is killed, and the rest of the node does
  not notice.
- A change is applied to the running container, without recreating it. A limit below
  what the container has already kills nothing: it gets no new processes until enough
  of them have ended.
- Without `pids_limit` the container has what the node's runtime gives it. With the
  systemd cgroup driver that is systemd's `DefaultTasksMax` (15% of the node's maximum
  unless configured), else no limit. Taking a declared limit away leaves the running
  container without one; it gets the node's default again when it is recreated.

The limit is per container. The sum over the containers of a node is not limited: with a
systemd slice as the agent's `--cgroup-parent`, set `TasksMax=` on the slice for that. A
container that is refused a process by the slice's limit may be below its own;
`pids_limit_hits_total` counts that on older kernels only (newer ones count it at the
slice).

The node needs cgroup v2. On v1 a container with `pids_limit` does not start.

## Choosing a value

Look at what the container has (`pids` below) over some time, and leave room: a Go or
Java program starts threads with the load and the number of CPUs, and a build starts a
process for each job. At the limit most programs fail in ways that do not name it.

## How to see it

- `container diff` has a line for a running container whose limit is not the declared
  one: `limits desired=cpu=none memory=none pids=2048 actual=...`. For a container that
  declares `pids_limit` the agent reads the limit from the kernel (`pids.max` of its
  cgroup), so a runtime that accepts the limit and does not set it is found too. If the
  agent cannot read it, the line says so.
- The metrics ([container-usage.md](container-usage.md)) `pids`, `pids_limit` and
  `pids_limit_hits_total` are measured for every container, whether it declares a limit
  or not. One without any limit in force has no `pids_limit` series.
- In the container, `/sys/fs/cgroup/pids.max`, `pids.current` and `pids.events`.

An agent that does not know `pids_limit` is not sent the container
([version-skew.md](version-skew.md)).
