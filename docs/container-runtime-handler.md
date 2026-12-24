# Choosing the runtime a container runs under

A container runs under the default runtime of its node's containerd, usually runc.
If the node has others, `runtime_handler` picks one by its name:

```
container apply --name web --node workload/n1 --image registry.example/web:1 --network pod --runtime_handler runsc
```

The name is that of an entry in containerd's configuration on the node:

```toml
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"
```

It must be a DNS label (lower-case letters, digits, inner hyphens, at most 63), as the
handler of a Kubernetes RuntimeClass. containerd has a `runc` handler even if the
configuration names none. After a change of the configuration restart containerd.

Without `runtime_handler` nothing changes. Declaring the name of the default runs
the same runtime, and keeps it if the node's default changes. Adding, changing or
removing the field recreates the container.

## On a node that does not have it

The agent asks containerd which handlers it has before it touches what runs. If the
name is not among them:

- the container is not created, and one that runs under an earlier declaration stays;
- the apply's error and `container diff` say why:
  `Container/RuntimeHandlerFailed: runtime handler "runsc": not configured in this node's container runtime, which has runc`;
- the agent tries again at every converge, so it starts once the node has the handler.

The control plane does not choose nodes by what they have: name nodes that have the
handler in `node`. With `*`, each node without it reports the error above. The agent
needs containerd 2.0 or later for this field; earlier ones do not say what they have.

An agent that does not know the field is not sent the container, as with any new field:
it removes the one that runs. Update the agents before the field is declared.

Only the name is checked. If the handler is there and does not work (its binary is
missing, say), the old container is already gone when the new one fails; declare
`update_deadline` to have it back.

`update_deadline` goes back to what was healthy, under the runtime that had. If that was
the default, the container is out of the sandbox again, and `container diff` says that the
update was rolled back.

## Who chooses

Whoever may apply containers, as for `devices`: there is only what the node's root has
configured. A handler can also give a container more than the default does (one with
`cgroup_writable`, or one that adds GPUs), so configure only what these people may use.
An access policy can restrict the field: `$env.args.runtime_handler`.

## With the other fields

- `user_namespace: pod`: the handler must have ID-mapped mounts, else the container is
  refused as above. containerd reports that only for handlers of the runc shim: not for
  gVisor or a VM.
- The handler must have the same cgroup driver as the default: the agent has one
  `--cgroup-parent` for all containers.
- A handler with a `snapshotter` of its own: images are pulled for the default one.
  containerd unpacks the image again when it creates the container, which fails if it
  has discarded the layers (`discard_unpacked_layers`).

gVisor has not been tried with kscale. From its source and documentation:

- It needs `network: pod`. On the host network, kscale's default, it refuses to start
  ("cannot run with network enabled in root network namespace"), unless the handler is
  configured with `--network=host`, which gives up its own network stack. containerd
  refuses only when the old container is gone.
- `seccomp` applies to the program only if runsc runs with `--oci-seccomp`. That is the
  default in the current source; check the version you have (`runsc flags`).
- For GPUs, `devices` is not enough: runsc needs `--nvproxy`.
- Check the limits, `pids_limit` and the usage metrics on the node before relying on them:
  they are read from the cgroup, where the processes are gVisor's.

## Check that it is in force

On the node, `crictl inspectp <pod sandbox ID>` shows `runtimeHandler`. In a gVisor
container, `dmesg` starts with gVisor's own banner.
