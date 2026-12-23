# The user of a container

A container's process runs as the image's user, which is root if the image names
none. These fields of a container decide it in the declaration instead:

| field | value | effect |
|---|---|---|
| `run_as` | `"uid"` or `"uid:gid"` | the process runs as that uid and gid. Without a gid, the gid is the uid's number |
| `no_new_privs` | `"true"`, `"false"` | `"true"`: executing a file gives no process of the container more privileges (`sudo` and other setuid programs, file capabilities). Not set: `"true"` with a `run_as` other than root, else `"false"` |
| `readonly_rootfs` | `true` | the container writes only to its volumes and to what the runtime mounts, such as `/dev/shm` and a directory for each `VOLUME` of the image (it goes with the container). A program that needs `/tmp` needs a volume there |

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 \
  --run_as 1000 --volumes '["work:/work"]' --restart always
```

Changing any of them recreates the container. A container that sets none is as
before. An agent without the fields does not get a container that sets one: the
container is removed there (`container diff` says `withheld`).

`run_as` takes numbers only. The image decides what uid a name is.

## Volumes

A new volume belongs to the agent's user, and others cannot write to it. When a
container with a `run_as` other than root mounts a volume read-write, the agent
makes the volume's directory writable for every uid (mode 0777, as a Kubernetes
`emptyDir`) if the volume is new, or still empty with the owner and mode (0755)
the agent gave it. In practice "every uid" is every container that mounts it.
Mount it `:ro` where a container must not write.

- Nothing else is changed, and no file ever changes its owner. If the uid may
  not write to a volume that has content (an earlier container ran as root, say) or
  other permissions, the container is created and the agent logs `the container's
  user cannot write to the top of its volume`. Give it the files on the node:
  `chown -R <uid>:<gid> <volume root>/<volume>`.
- A container whose image names a user, without `run_as`, gets no such volume:
  declare that uid.
- The volume root must be closed to the node's other users, or the container is
  refused until you `chmod o-rwx` it.
- A program that insists on owning its data directory (PostgreSQL does) needs a
  directory of its own inside the volume.
- `env_files` are read by the agent, not by the container's user: the agent's user
  must be able to read them. `secret_files` are readable for every user.

## With other fields

- `user_namespace: pod`: `run_as` is the uid in the container, 0 to 65535. On the
  node it is another one. Files in volumes have the uid of the declaration.
  Without it, uid 1000 in the container is uid 1000 on the node, which may be a
  person's account there.
- `capabilities` is refused with a `run_as` other than root, unless `no_new_privs`
  is `"false"`. The kernel then gives a capability only to a program file that has
  it set (`setcap`).
- On the host network, a uid other than 0 binds no port below 1024
  (`net.ipv4.ip_unprivileged_port_start`).
- Groups that the image's `/etc/group` gives the uid are added to the process.

## Requiring it

`run_as` and `no_new_privs` are visible to access policies as `$env.args.run_as`
and `$env.args.no_new_privs` of `container apply`. A uid N is
`"N"` or `"N:<gid>"`, so a policy has to match both (root: `"0"` and `"0:<gid>"`),
and `""` leaves the user to the image. No
policy does this by default. `readonly_rootfs` does not reach policies.

## Downgrading the agent

As for `user_namespace` ([container-user-namespace.md](container-user-namespace.md)):
an older agent refuses its restart and rollout records while a container in them
sets one of these fields.
