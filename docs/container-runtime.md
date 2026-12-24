# What runs the containers: versions and readiness

The agent of a workload node asks the node's container runtime every minute which version
it is, which OCI runtimes it uses, and whether it is ready.

```
cli --resource node --op list
```

has them side by side for all nodes, in `container_runtime`:

```
"container_runtime": ["containerd v2.1.0", "runc 1.3.3"]
```

The versions are written as the programs write them: a release of containerd itself has a `v`,
a distribution's may not.

The OCI runtime of the default handler comes first, then those of the other handlers
([container-runtime-handler.md](container-runtime-handler.md)). The field is empty if
nothing is known: the node is not connected, has just started, its agent is older than this
feature, or its runtime does not answer.

`cli --resource stats --op get --common_name <node>` has the details, in `container_runtime`:
`oci_runtimes` by handler with the reason when a version is unknown (`oci_error`), the
conditions that do not hold (`runtime_not_ready`), and why the runtime could not be asked
(`runtime_error`).

## When the version of an OCI runtime is unknown

`node list` then says `OCI runtime unknown (handler <name>)`. It is so when

- containerd is older than 2.0, or the runtime is not containerd;
- the OCI runtime does not tell. runc does from 1.1, and crun does. youki does not;
- the handler has another shim than runc's (gVisor, a VM).

The agent does not run the binaries itself: containerd does, and answers with the version of
the one that the handler is configured with.

## Reading a version

A version does not say whether a fix is in it: distributions add fixes to an older version.
So kscale does not judge the versions, nor alert when nodes have different ones. For a
vulnerability, take the nodes from `node list` whose version is before the fix or unknown,
and look up the package of the distribution on them.

The versions of the CNI plugins are not reported.

## Alert

`container_runtime`, in `cli --resource alert --op list`, in the control plane's log, and told
by nodewatch once it has lasted for 5 minutes:

- the runtime does not answer, or it says that it is not ready (`RuntimeReady`): no container
  can be created on the node, those that run go on;
- `NetworkReady`: containerd has loaded no CNI configuration, and a container with
  `network: pod` is declared on the node. On a node that has none it is only in the stats.
  With a configuration, a plugin that is missing or fails does not show here, but when a
  container is created (`container diff`).

The agent goes on trying to create what is declared all the same.
