# The pod guard

On a workload node every pod with a network of its own has a guard: two small eBPF programs
that the CNI plugin (`kscale-cni`) attaches to the host end of the pod's veth.

- `kscale_guard`, on what the pod sends: drops all but ARP. The datapath's program runs ahead
  of it and decides while it is attached.
- `kscale_nofwd`, on what is sent to the pod: drops what the node routes there from another
  interface.

While `workloadagent` is down, and its datapath is not pinned (`--netdp-pin-dir`), the guard is
all that fences the pods. `kscale_nofwd` is needed all the time: the datapath does not
do that. The agent's `kscale_lgate`, which some pods have ahead of it, is another thing
([local-ports.md](local-ports.md)).

The guard hangs on two files per pod in `/sys/fs/bpf/kscale-cni/guard`, and is gone when they are
removed. Without `<veth>`, what the pod can send does not change until the agent stops.
Without `<veth>_fwd`, on a node that forwards (`ip_forward`), others on the network can send to
the pod at once.

## Is a guard missing?

The agent looks every `--converge-interval` (30 seconds). It logs `pod guard missing` with the
veths (`ingress` is `kscale_guard`, `egress` is `kscale_nofwd`), and the node's `/metrics` has:

| metric | meaning |
|---|---|
| `ksdk_workload_pod_guard_missing` | hooks without a guard, two per pod. Anything but 0 needs a repair. No series: not known |
| `ksdk_workload_pod_guard_check_ok` | 1 if the last look saw every pod and is recent |

The agent is not root, so it sees that a program is attached in the guard's place, not which
one. It cannot tell a guard of an older `kscale-cni`, or the program of something else on
the node, from the current guard. It does not repair either: the guard is there for when the
agent fails, so the agent has no access to it.

## Repair

As root on the node, with the path the plugin is installed at:

    /opt/cni/bin/kscale-cni ensure-guards

It attaches the guards that are missing, and gives a guard with other instructions than this
`kscale-cni` has the current program, in place: the pod is not recreated and is never without
a guard. It prints a `repaired:` line for each, and nothing if all is well. The exit code is 1 if
a guard could not be repaired. The agent need not run.

Every pod that is created on the node does the same for the others. Run the command:

- after installing a new `kscale-cni`, since the pods that run keep the guard they were
  created with (a runtime that calls CNI's `CHECK` gets an error for them until then);
- from a timer, on a node where pods are seldom created.

If the node's CNI config sets `dataDir`, give the same directory as `-data-dir`: the lock that
keeps the command apart from a pod being created or deleted is there. With another one, a pod
created at the same moment can lose its guard; the next run puts it back.

A `kscale-cni` from before `ensure-guards` does not see that a guard is another build's. Going
back to one leaves the newer programs on the pods that run. To get its own back, remove the
files in `/sys/fs/bpf/kscale-cni/guard` and create a pod: until then the pods have no guard.
