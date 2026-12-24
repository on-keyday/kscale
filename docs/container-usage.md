# What containers use: CPU, memory, processes, throttling, OOM kills

The workload agent measures every running container it manages, every
`--usage-interval` (default 15s, 0 = off). The values are Prometheus metrics of
the node, so they reach Prometheus through `metricsgw`. To read them once:

    cli --resource stats --op scrape-metrics --common_name <node>.workload.dp.system.<domain>

Every series has the labels `instance` (the node) and, but for `usage_sampled`,
`container` (the declared name). The names below are without their prefix `ksdk_workload_container_`.

| metric | part | read from |
|---|---|---|
| `cpu_usage_seconds_total` | `usage` | CRI `ListContainerStats` |
| `memory_working_set_bytes` | `usage` | CRI `ListContainerStats` |
| `cpu_limit_cores`, `memory_limit_bytes` | `limits` | CRI `ContainerStatus`: the limit in force |
| `cpu_periods_total`, `cpu_throttled_periods_total`, `cpu_throttled_seconds_total` | `events` | cgroup v2 `cpu.stat` |
| `memory_limit_hits_total` (`max`), `oom_kills_total` (`oom_kill`) | `events` | cgroup v2 `memory.events` |
| `pids`, `pids_limit`, `pids_limit_hits_total` | `events` | cgroup v2 `pids.current`, `pids.max` (declared or the node's default), `pids.events` (`max`) |
| `oom_score_adj` | `events` | `/proc/<pid>/oom_score_adj` of the container's first process |
| `usage_measured{part}` | | 1 if the last sample has the whole part, else 0 |
| `usage_sampled` | | 1 if the node's last sample is recent and the runtime could list its containers, else 0 |

Disk use has metrics of its own: [container-disk.md](container-disk.md).

## Reading them

- **A missing series is not 0.** A value that could not be read has no series, and
  `usage_measured` of its part is 0. The agent logs the reason when it starts to
  fail. A limit without a series, while `usage_measured{part="limits"}` is 1, means
  that there is no limit; for `pids_limit` the part is `events`. While `usage_sampled` is 0 no container of the node has
  any series, `usage_measured` included.
- **A stopped container has no series**, not its last values. The agent drops them
  at its next sample.
- **The counters start from 0 when a container is recreated.** Do not read a
  counter as a total since the declaration. `rate()` and `increase()` see most
  resets, but not what a new container counted before its first sample: a child
  killed right at the start is in `oom_kills_total`, not in its `increase()`.
- **An OOM kill that ends the container is not here**, because its cgroup goes with
  it. `container diff` shows the runtime's reason for the last exit (`OOMKilled`).
  `oom_kills_total` is for the kills that the container survives.
- `cpu_throttled_seconds_total` can grow faster than the clock: the kernel adds up
  the CPUs.
- The working set can stay close to the limit because of active page cache.
  `memory_limit_hits_total` growing shows that the kernel has to reclaim.

## Queries

CPU in use, in cores, and as a share of the limit:

    rate(ksdk_workload_container_cpu_usage_seconds_total[5m])
    rate(ksdk_workload_container_cpu_usage_seconds_total[5m]) / ksdk_workload_container_cpu_limit_cores

Highest sampled memory of the last week. Check it before lowering
`memory_limit_bytes`: a limit below what the container uses makes the kernel kill
its processes. Leave room, because a peak between two samples is not in it:

    max_over_time(ksdk_workload_container_memory_working_set_bytes[7d])

Share of the CPU limit's periods in which the container was held back:

    rate(ksdk_workload_container_cpu_throttled_periods_total[5m]) / rate(ksdk_workload_container_cpu_periods_total[5m])

Containers that run and have lost a process to the OOM killer:

    ksdk_workload_container_oom_kills_total > 0

Containers that were refused a process or thread in the last 10 minutes, and those above
80% of their limit ([container-pids-limit.md](container-pids-limit.md)):

    increase(ksdk_workload_container_pids_limit_hits_total[10m]) > 0
    ksdk_workload_container_pids / ksdk_workload_container_pids_limit > 0.8

Containers that still have the OOM score of an older agent
([container-capacity.md](container-capacity.md#when-the-node-runs-out-of-memory)):

    ksdk_workload_container_oom_score_adj < 1000

And those whose score is not known, all of a node with an older agent among them:

    ksdk_workload_container_usage_measured{part="events"} unless on (instance, container) ksdk_workload_container_oom_score_adj

What is not measured, by container and by node:

    ksdk_workload_container_usage_measured == 0
    ksdk_workload_container_usage_sampled == 0

## What the agent needs

It reads `/proc/<pid>/cgroup`, `/proc/<pid>/oom_score_adj` and `/sys/fs/cgroup` of
the node, which any user may read. A unit that hides other users' processes (`ProtectProc=invisible`) or has a
cgroup namespace of its own takes the `events` part away. On
cgroup v1 that part is not measured. The agent checks a declared `pids_limit` with the
same files: without them `container diff` says that the limit could not be read.
