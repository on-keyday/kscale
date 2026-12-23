# seccomp for containers

A container runs under the container runtime's own seccomp profile
(`RuntimeDefault`) unless its declaration says otherwise. The `seccomp` field of
`container apply` takes:

| value | system calls | recreates the container |
|---|---|---|
| not set | the runtime's profile | no: one created before this default existed stays unfiltered until its next recreate |
| `runtime-default` | the runtime's profile | yes |
| `unconfined` | no filter | yes |

containerd's profile refuses, among others, `io_uring_*`, `bpf`,
`perf_event_open` and `userfaultfd`. A refused call returns an error (usually
`EPERM`); the process is not killed. Many programs fall back, some exit.

## Before an agent with this default is deployed

The upgrade itself recreates no container, so a container that needs a refused
call breaks later: at its next crash, update or node reboot. Find those first.

1. On the node, list the processes that hold an io_uring now:
   `find /proc/[0-9]*/fd -lname '*io_uring*' 2>/dev/null` (as root). This misses a program
   that only tries it at startup, and every other refused call.
2. On a test machine, run the image with the profile set to log instead of
   refuse: take the profile from a filtered container
   (`crictl inspect <id>`, `.info.runtimeSpec.linux.seccomp`), set its
   `defaultAction` to `SCMP_ACT_LOG`, run the image with that file
   (`ctr run --seccomp --seccomp-profile <file>`), and exercise it. The kernel
   log (or audit log) then has a `type=1326` (`SECCOMP`) line with the number of
   each system call the real profile would refuse.
3. Declare `seccomp: unconfined` on the containers that need it.

Order: control plane, then these declarations, then the agents. An agent without
the field runs everything unfiltered, so the control plane sends it
`unconfined` containers as before. A container that declares `unconfined` is
recreated once when its node's agent is upgraded.

`runtime-default` is not sent to an agent without the field, and the container
is removed there. Declare it only after the agents are upgraded.

## Turning it on for a running container

Declare `seccomp: runtime-default`. With `update_deadline` set, the node goes
back to the unfiltered container if the filtered one does not stay up. An
undeclared container that was healthy before the upgrade also goes back
unfiltered when a later update of it fails. There is no such way back when the
filter arrives by itself (a crash, a reboot, a rotated secret): the declaration
did not change.

## Downgrading the agent

An older agent does not read the newer agent's rollout record: it forgets the
last healthy declarations, and tries an update that was rolled back again. So
before a downgrade, re-declare the version that runs for every container whose
last update was rolled back. An older agent also:

- loses every container that declares `runtime-default` (see above): take the
  value out first;
- refuses its record for a restart without the control plane while any container
  on the node declares `seccomp`: until the control plane answers, such a node
  starts nothing after a reboot.

## Check that it is in force

`grep Seccomp: /proc/<pid>/status` on the node, or `/proc/self/status` in the
container: 2 = filtered, 0 = not.

The filter is installed by the OCI runtime. runc 1.3.0 and youki's release
binaries (0.6.0, 0.7.0) do it. Do not go by `youki features`: it reports
`"seccomp": null` all the same.
