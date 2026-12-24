# Volumes on the nodes

A container's `volumes` (`name:/path[:ro]`) are directories on its node. The workload
agent makes one when the first container that names it is created there. It outlives
the container, and containers of one node that name the same volume share it.

A volume does not move. A container declared on another node starts there with a new,
empty volume, and the data stays on the old node.

## Listing

    cli --resource container --op volumes [--volume <volume>] [--node <node>]

One line for each volume on each connected workload node:

    node1.workload.dp.system.example data: declared by api, web given to web at 2026-01-01T10:00:00Z created 2026-01-01T09:00:00Z
    node1.workload.dp.system.example db: orphaned given to db at 2026-01-01T10:00:00Z (db, declared on workload/node2, uses a volume of this name there; this data did not move)

| the line says | meaning |
|---|---|
| `declared by` | containers declared on this node name it in `volumes` or `env_files`. More than one: they share it |
| `not declared, but in use on the node by` | a container that is still there has it mounted, or an update may go back to a declaration with it (`its last healthy declaration`) |
| `orphaned` | neither |
| `given to X at T` | when the last container with it was created. Not when it was last written to |
| `created T` | when the agent made it. A recent time under a container that should have old data: it moved here without them |
| `uses N bytes` | the disk its files take, as last measured: a minute ago or more, the longer the more volumes and files the node has ([container-disk.md](container-disk.md#how-it-is-measured)). `size unknown`: it could not be measured |
| `deleted, but files are left in` | see below |

The agent keeps the times in `<data>/volumes.workload.json`. They are missing for a volume
that no container was created with since the agent began to keep them, and `created` for
one that somebody made by hand. A volume that is removed by hand and made again within
one converge interval (30 seconds) keeps its old times.

## Deleting

Nothing deletes a volume by itself. To delete one with its data, for good:

    cli --resource container --op delete-volume --volume <volume> --node <node>

`--node` names one connected node: its CommonName, `workload/<node>` or `<node>`. `*` and
`workload/*` are refused even while only one node is connected.

It is refused

- while a container declared on the node uses it, or anything else listed above does. A
  last healthy declaration stops counting once a newer one with `restart: always` has been
  healthy, or when the container is no longer declared there;
- if it is not a plain directory (a symlink is not followed), or a filesystem is mounted
  in it;
- if the control plane has not sent the node its containers since the agent started;
- if the agent did not get to it within 10 seconds, as the request was held up on its way,
  or the agent was busy or its container runtime slow (try again). The agent counts them
  by its own clock, from a permit that the control plane gets from it right before;
- if the agent or the control plane is from before there were such permits. Update it.

A container of another runtime client counts only if it mounts the volume or something in
it. One that mounts the volume root or a directory above it does not keep any volume.

While a volume is being deleted, `container apply` refuses a container that uses it on
that node, and the other way round. Other applies are not held up. If the node does not
answer, this lasts for 30 seconds: until then it may still delete the volume.

Both operations are for the admin role alone. The deletion is in the change records:
`allowed` means that it deleted the volume, also if files of it are left, and `failed` that
it did not, for the reason in the error (that there is no such volume, for one). Only with
the error `may have been deleted` is it not known, as the node did not answer.

A deletion goes on when the command is interrupted.

### Files that are left

An agent that does not run as root cannot remove everything: a directory that a
container's user (root included) made in the volume can only be emptied by that user or
root. The volume is deleted then too, and its name free. The command succeeds, and its note
names the directory with the rest, `<volume root>/.deleted-<volume>.<random>`. Remove that
on the node as root. To have the agent try again, give `delete-volume` that directory's name
(`.deleted-<volume>.<random>`) as the volume; that fails if files are left again. A new
volume that has the old name is not touched.

The agent also tries again each time it starts, so a removal that was cut short goes on.

As long as something is left that the agent could not remove, there is the alert
`volume_files_left` for the node (`cli --resource alert --op list`, the control plane's log,
and nodewatch once it has lasted for 5 minutes), with how many deleted volumes it is of, the disk they use and one of the
directories. `container volumes` has them all, with the reasons. The node's `/metrics` count
them too, with those that are being removed ([container-disk.md](container-disk.md#metrics)).

An agent with `CAP_DAC_OVERRIDE` and `CAP_FOWNER` (for directories with the sticky bit)
leaves only immutable files, but can read and write every file of the node.
