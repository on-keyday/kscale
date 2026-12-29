# How much disk a container uses, and a limit to compare it with

A container that fills the node's disk stops more than itself: no image can be pulled and
no container created there any more. The workload agent measures what each container and
each volume uses, and `container diff` names a container that uses more than it declares:

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 --volumes '["work:/work"]' --disk_limit_bytes 21474836480
```

The value is at least 1048576 (1 MiB). 0, the default, declares no limit.

By default nothing else happens: no write fails and the container runs on. What to do is
yours to decide: raise the limit, delete files, or declare the container without what fills
the disk.

## Stopping a container that is over its limit

With `--disk_limit_action stop` (the default is `report`) the node stops the container, with
its `stop_timeout`, once it is measured to use more than `disk_limit_bytes`. Only what was
measured after the declaration counts for that; the next measurement comes early if the one
before is over the limit. The container stays there, stopped, and none is created in its
place: this frees nothing, but it writes no more. `container diff` says
`Disk/StoppedForDisk`, what uses the disk, and how it starts again.

**Whatever the reason was, what starts again is a new container with an empty writable
layer. What the old one wrote there is lost.** Copy out what you need while it is stopped.

| what is too large | it starts again |
|---|---|
| its volumes | by itself, once they are within the limit. Delete files in the volume root on the node, or from another container that mounts the volume |
| its writable layer, with the volumes | when it is applied again, also unchanged |
| not known: not all could be measured since, the agent does not measure (`--disk-interval 0`), or its record of what it stopped cannot be read | when it is applied again |

A higher limit, or `report`, is an apply too. A new value of a `workload_secret` that the
container gets makes a new container as well. A container with `restart: never` that was
stopped is not started again; delete it and declare it anew.

It also holds for a container that does not run yet: none is created while its volumes alone
are over the limit. If they were so before the declaration, it waits for the next measurement,
which comes early. And for one that is to be replaced by a changed declaration:

- If the new one cannot be created at once, as its image has to be pulled, the old one is
  stopped meanwhile if it is over the new limit with its writable layer and those of the
  declared volumes that it can write to.
- If the volumes of the new one are over the limit, but not because of what the old one can
  write to, the old one runs on and is replaced once they are within it. `container diff`
  has a `Disk/QuotaExceeded` line that says so.

For an update with an `update_deadline`, being stopped before it is healthy, or not started
for that long, can count as a failed update, and the node goes back to the last healthy
declaration.

Know before you use it:

- **It is not a quota.** Between two measurements the container can write more than its limit
  ([How it is measured](#how-it-is-measured)). Leave room on the disk for that.
- What the agent cannot look into does not count, so a container whose volumes are closed
  to the agent may never be stopped. `Disk/DiskUseUnknown` in `container diff` shows this.
- A volume that several containers write to counts for each of them: each one with `stop` is
  stopped, whichever wrote the most.
- An agent that does not know `disk_limit_action` only reports. `container diff` then has
  `Disk/DiskUseUnknown: disk_limit_action stop is not in force`. With `--disk-interval 0`
  nothing is stopped either, but what was stopped before stays so.
- **Going back to a version that does not know `disk_limit_action`**, of the agent or of the
  control plane, starts every stopped container again, with an empty writable layer. Copy
  out what you need first.
- The agent keeps what it stopped in `disk_holds.workload.json` in its data directory, with
  a file beside it that keeps room to write it (16 KiB each, some 80 containers) when the
  disk is full. If it cannot be written all the same (on btrfs, say), the container is stopped all the same, and `container diff` says
  that an agent that starts before the record is written starts the container again.

## What counts

- The **writable layer**: what the container changed in its root filesystem. It is gone when
  the container is recreated. Data that should outlive that belongs in a volume.
- **Each volume it can write to**, all of it. A volume that several containers write to
  counts in full for each of them. One mounted `:ro` does not count. The volumes are those of
  the declaration, also while the container of an earlier one still runs.

Not counted: the image, the logs (rotated, see the agent's `--log-max-size`), `/dev/shm`, and
the image's own `VOLUME`s that no declared volume covers. What counts is the space taken: a
sparse file by its blocks, a file with several names once. A file that was deleted but is
still open is not seen in a volume.

## Reading it

| where | what |
|---|---|
| `container diff` | `Disk/QuotaExceeded`: more than the limit, with the parts. `Disk/DiskUseUnknown`: the container runs and has a limit, but it is not known whether it keeps it. A measurement that fails counts only after three in a row, also after the agent has started again. Either is a line `<node> <name> disk: …` of its own. A container within its limit, or without one, has none |
| `container get` | `disk_usage`: one line for each node, with or without a limit |
| `container volumes` | `uses N bytes` for each volume, also one that nothing uses |

`at least N` means that not all could be looked at, for the reason in brackets. What is there
is enough to say that a limit is exceeded, but not that it is kept. The first
two measurements in a row that fail leave the one before them in place, unless they find more.

A declared volume that is not on the node, or is not a plain directory, is `unknown`, not 0.

A change of the limit is compared with the last measurement at once in `container diff`. It
does not touch a container that is within it.

When the root filesystem of a node is nearly full, the alert `disk_low` names the three
largest volumes and writable layers there, from 100 MiB on, also of containers without a
limit and volumes that nothing uses. Volumes on another filesystem are left out. A writable
layer is named even if the runtime keeps it on another filesystem.

An agent that does not know `disk_limit_bytes` runs the container without it. `container diff`
then has `Disk/DiskUseUnknown: disk_limit_bytes N is not checked` until the agent is updated.

## Metrics

On the node's `/metrics`, with the prefix `ksdk_workload_`:

| metric | meaning |
|---|---|
| `container_writable_layer_bytes{container}` | no series: not known |
| `container_writable_layer_measured{container}` | 0: the runtime could not say |
| `volume_bytes{volume}` | a lower bound while `volume_measured` is 0 |
| `volume_measured{volume}` | 1 if all of the volume could be looked at |
| `deleted_volumes` | deleted volumes with files still on the node ([container-volumes.md](container-volumes.md#files-that-are-left)) |
| `deleted_volumes_bytes` | the disk those files use, a lower bound |
| `disk_sampled` | 0: there is no recent measurement, and none of the series above |

## How it is measured

The agent asks the runtime for the writable layers, and walks the files of every volume, one
after the other, each for at most 30 seconds. Then it rests for `--disk-interval` (default 1m,
0 = never measure), or for four times as long as that took if that is longer. So the interval
grows with the number of volumes and of files in them: ten volumes that take 30 seconds each
are measured every 25 minutes. A container can write more than its limit in between.
`measured T` in `disk_usage` is the time of the oldest part.

While a container is declared with `disk_limit_action: stop`, the agent also looks at the
free space of the volumes' filesystem every 5 seconds. Once that has lost as much as such a
container can still write (at least 64 MiB), the next measurement begins early, but not
before the agent has rested for as long as the last one took. A writable layer on another
filesystem does not have this. The next measurement also begins early, with the same
rest, if a container is over a limit that was declared after the last one.

An agent that does not run as root cannot look into directories that a container's user
closed to others (mode 0700, as container storage and databases have). Such a volume is
measured as `at least`, and a container with a limit then has a `DiskUseUnknown` line for as
long as it is not over it. `CAP_DAC_READ_SEARCH` lets the agent look into them; with it, the
agent can read every file of the node.

What is on another filesystem mounted in a volume, or in a btrfs subvolume in it, is not
counted, and the volume is then measured as `at least`.
