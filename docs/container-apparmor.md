# AppArmor profile of a container

On a node with AppArmor, containerd runs every container under its default
profile. That one refuses `mount`, for example, so a container that makes
containers itself does not work under it. `apparmor_profile` names another one:

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 \
  --restart always --apparmor_profile kscale-nested
```

| value | profile |
|---|---|
| not set | the runtime's default, where the node has AppArmor |
| `kscale-<name>` | the profile of that name, which must be loaded on the node |

After `kscale-` come 1 to 120 letters, digits, `.`, `_` and `-`, the first one a
letter or digit. `container apply` refuses any other name, `unconfined` too. This
keeps a profile that the node has for something else from being taken by mistake.
It does not look at the rules: a `kscale-` profile that allows everything, or is in
complain mode, confines nothing.

Changing the field recreates the container. A container that does not set it is as
before.

## Loading the profile

kscale does not put profiles on nodes. On every node the container may run on, as root:

1. Write the profile to `/etc/apparmor.d/kscale-nested`. Its name in the file
   (`profile kscale-nested ... {`) is what the declaration names.
2. Load it: `apparmor_parser -r /etc/apparmor.d/kscale-nested`. Files in that
   directory are loaded again at boot by the distribution's `apparmor` service.
3. Check: `grep '^kscale-nested ' /sys/kernel/security/apparmor/profiles` says
   `(enforce)`.

Load it before you declare it. Loading changed rules under the same name applies
them to the containers that run; nothing is recreated.

## When the node does not have it

The container is not created, and the agent tries again until it can be. The reason is
in the error of `container apply` and in `container diff`:

- `Container/ApparmorProfileFailed`: the agent saw that the kernel runs without
  AppArmor, or that the profile is not loaded. The container that ran before keeps
  running.
- `Container/CreateFailed`: the runtime refused. The container that ran before is gone
  by then. With `update_deadline` set, the node goes back to the last healthy
  declaration when the deadline passes; without it, nothing runs until the cause is
  gone or the declaration changed. containerd says one of these:
  - `apparmor profile not found <name>`: the profile is not loaded, and the agent does
    not run as root: only root may read the kernel's list of profiles.
  - `apparmor is not supported`: `/sbin/apparmor_parser` is not installed, containerd's
    configuration sets `disable_apparmor`, or containerd runs in a container or without
    `/sys/kernel/security`. No container of that node has a profile then, the default one
    neither. containerd looks once, so restart it after a change.

A rollback goes back to the profile that the healthy declaration had, or to the default
one if it had none.

A node whose agent does not know the field does not get the container, and one that
ran there without the field is removed (`container diff` says `withheld`). Update the
agents first.

## Check that it is in force

`cat /proc/<pid>/attr/current` on the node, with the pid of a process of the
container: `kscale-nested (enforce)`.

## With other fields

The profile only takes away or leaves what the container could do otherwise. It
grants no capability, and `seccomp` filters system calls as before.

gVisor (`runtime_handler`) ignores the profile: the container runs without it, and only
gVisor's own log says so.

## Downgrading the agent

As for `user_namespace` ([container-user-namespace.md](container-user-namespace.md)):
an older agent refuses its restart and rollout records while a container in them
sets this field.
