# User namespaces for containers

By default root in a container is the node's root (uid 0). With
`user_namespace: pod` the container has a user namespace of its own: its uids
and gids 0-65535 are 65536 unprivileged ones of the node, which no other
container of the node has. A process that gets out of the container is then an
unprivileged user of the node.

| value | root in the container is |
|---|---|
| not set, `host` | the node's uid 0 |
| `pod` | an unprivileged uid of the node (1879048192 or above) |

Changing between the two recreates the container.

## What the node needs

- containerd 2.0 or later. For a container on the host network (the default) it
  must also bind the node's `/sys` into such a container; 2.3.2 does. One that does
  not refuses the create.
- An OCI runtime with ID-mapped mounts: runc 1.2 or later, or crun 1.9 or later.
  No youki release up to 0.9.0 has them. It does not have to be the node's
  default runtime: if the default cannot, the agent uses the first other handler
  (by name) in containerd's configuration that can. containerd has a `runc` handler
  even if the configuration names none. The handler must have the same cgroup driver
  as the default. A wrapper around runc (for GPUs, say) counts as one
  that can. containerd reports which can: `crictl info`,
  `runtimeHandlers[].features.user_namespaces`. If none can, the container is not
  created, the one that runs stays, and the apply's error says so. The same holds if the
  container declares a [`runtime_handler`](container-runtime-handler.md) that cannot: the
  agent takes no other in its place.
- A volume root closed to other users. Root in the container can leave a setuid
  file of uid 0 in a volume, and a process that got out must not be able to run
  it. The agent creates the directory with mode 0700. One made by an earlier agent
  has mode 0755: if no directory above it is closed either, a container with
  volumes is refused until you `chmod o-rwx` it.
- A kernel and filesystems with ID-mapped mounts: Linux 5.19 for the image
  (overlayfs), 6.3 for `secret_files` (tmpfs), and a filesystem that has them for
  the volumes and, with `network: pod`, for the agent's data directory (ext4, xfs
  and btrfs do, NFS does not). The agent does not check this. The
  runtime refuses the container then, after the old one is gone: set
  `update_deadline` to have the node go back.

`update_deadline` goes back to what was healthy. If that ran without a user
namespace, root in the container is the node's root again, and `container diff`
says that the update was rolled back. Without a deadline the node never does that.

## What changes for the program

- Files in volumes and secret files have the ids that the container sees, as
  without a user namespace. The two kinds of container can share a volume, and
  switching needs no `chown`. Only ids 0-65535 exist in the container: a file of a
  higher one shows as 65534, and root in the container cannot change it.
- `capabilities` is refused together with `pod`: the kernel honours `IPC_LOCK` and
  `SYS_RESOURCE` only in the node's own user namespace.
- On the host network, the container's root has no rights over the node's network:
  it cannot bind a port below 1024 (`net.ipv4.ip_unprivileged_port_start`). On the
  pod network it can.
- Nested containers have 65536 ids to divide: an `/etc/subuid` in the image must
  stay below 65536.

## Check that it is in force

`/proc/self/uid_map` in the container, or `/proc/<pid>/uid_map` on the node: the
second number is where the container's uid 0 is on the node. It is 0 without a user
namespace.

## Downgrading the agent

An agent without the field does not get a container that declares it: the container
is removed there. Such an agent also refuses:

- its record for a restart without the control plane, while a container on the node
  declares the field;
- its rollout record, while the last healthy declaration of a container on the node
  does: it then has nothing to go back to for any container, and tries an update
  that was rolled back again.
