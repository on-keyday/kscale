# WorkloadService: adding a field to ContainerSpec

The generated decoders skip field numbers they do not know. An agent built
before a `WorkloadServiceContainerSpec` field existed therefore drops that
field and runs a container that differs from the declared one: no memory
limit, a missing secret env, no egress.

The control plane prevents this for fields added after `Features`. Before each
push it asks the agent which spec fields it knows (`WorkloadService.Features`).
It does not send a container whose spec sets a field outside that set. The
agent then removes that container or never creates it. The reason is reported
against that container only:

- as the error of that container's own `container apply`, when the apply's
  push is confirmed:
  `container "<name>" is stored but not sent to N node(s): <node>: the node's workload agent does not support <fields>; update the agent`;
- in `container diff`, as `<node> <name>: withheld (...)`;
- in the control plane's log, as a warning on each push.

The node's `container` reconcile status stays OK. An apply of another container
or of a `workload_secret` is not answered with the message, and the node does
not raise a reconcile alert.

A container that sets none of the newer fields is sent as before: an unset
field is not on the wire, so the agent loses nothing. A node whose agent cannot
answer `Features` gets no push and keeps what it runs. The exception is an
agent without the method (Unimplemented).

An agent that predates `Features` is taken to know fields 1–20, every field
that existed when `Features` was added. Agents built just before it apply all
of them. A control plane updated before those agents, or an agent rolled back
to such a build, therefore keeps every container that runs today.

Neither side keeps a list of fields. The agent reads its set from the
generated Go type (`proto.KnownFields`). The control plane reads the fields a
spec uses from its encoding (`proto.PresentFields`).

## Steps

1. Add the field to `workload_service.proto` with a new number. Never reuse or
   renumber one: `./generate.sh` checks this. Run `./generate.sh`. Use a type
   that `proto.KnownFields` can read: a scalar, string, bytes, enum, a repeated
   one of these, or a message. Not a oneof, a map, or an `optional` scalar.
   Otherwise the agent cannot answer `Features` and the control plane pushes
   to it no more (the `fieldset_test.go` test fails first).
2. In the same change, make the agent apply it: carry it into `workload.Spec`
   in `specFromProto` (`cmd/workloadagent`) and implement it in the engine.
   The agent reports every field of its generated type as known, so a field
   must never land in the proto before the agent honors it.
   `TestSpecFromProtoCarriesEveryField` fails when the field does not reach
   `workload.Spec`. It cannot check that the engine acts on the field.
3. Have the control plane send it: add it to `resource.yaml` (the `container`
   resource) and to `reconcile.ContainerSpecOf`. Validate it in
   `workload.Spec.Validate` so that `container apply` refuses a bad value.
4. Nothing else is needed for old agents. They do not report the new number,
   so a container that uses the field is withheld from them until they are
   updated.
5. Update the field counts in the tests that pin them (`fieldset_test.go`,
   `reconcile/container_test.go`, `cmd/workloadagent/features_test.go`).

Deploy agents before the control plane ([docs/version-skew.md](../../docs/version-skew.md)
has the rules for all agents). When the order is broken, nothing that
runs stops until a container is declared with the new field. That container is
then not created on a node whose agent is not yet updated. If it was running
there in an earlier form, it is removed there. It does not run without the
field. Rolling an agent back below a field that a container uses has the same
effect on that node.

## Limits

- **Every new field is must-understand, but for `disk_limit_bytes`,
  `disk_limit_action` and `egress6`.** If an agent lacks
  any other field that a spec sets, the container is withheld.
  The enforced limits, `secret_env` and `secret_files` change what runs. Without
  `user_namespace` the container's root is the node's root, and without `run_as`,
  `no_new_privs` or `readonly_rootfs` it runs with more rights than declared, as it may without
  `runtime_handler`, under the node's default runtime, and without `apparmor_profile`, under the
  runtime's default profile. `egress`, `peer_ports`,
  `local_ports` and `dns` leave a container that cannot do what it declares, and nothing
  shows why. Without `image_pull_secret` the pull fails as if no login had been declared. Without `update_deadline` (and `revision`, sent only with it or `disk_limit_action: stop`) a
  broken update stays, although its declaration says that it is rolled back. Without
  `egress_max_age` the egress would go on past its limit. `peer_group_ports` is sent
  also while the group is empty: were it not, a container joining the group would have
  the one that lets it in removed from a node with an older agent. One
  value is exempt: `seccomp: unconfined` is sent to an agent without `seccomp`
  too, because such an agent runs every container unconfined
  (`reconcile.ContainerWithheld`).
- **`disk_limit_bytes` is left out for an agent that lacks it**
  (`reconcile.containerRequest`). It is only compared with what the container uses,
  and to remove a running container for that would do more harm than the missing
  comparison. `container diff` says that the limit is not checked there. The same goes for
  `disk_limit_action`: without it a container over its limit is only reported. Another field
  that changes nothing in what runs needs both parts too: leaving it out, and saying so.
  This is the ext4 compat / incompat split.
- **`egress6` is left out for an agent that lacks it.** It has the entries of the declared
  `egress` with an IPv6 destination. Without them the container reaches less than declared,
  never more, and `container diff` and that container's `container apply` say so.
- **A new kind of value in an old field is not detected**, because only field numbers
  are compared. DNS names in `egress` are one: an agent from before them refuses the
  whole container. They are left out for it (`reconcile.ContainerSpecFields.ReadsEgressNames`,
  which goes by a field that was added right after them), and `container diff` and that
  container's `container apply` say so.
  Give a new kind of value a field of its own instead.
- **Only top-level fields are checked.** A field added inside a nested message
  would not be detected. Add a top-level field instead, or extend the check.
- **Fields 1–20 are assumed for an agent without `Features`.** An agent built
  before some of fields 12–20 is not detected. It drops those fields as it
  always did. The check covers field 21 and later.
- **A withheld container raises no alert.** It shows in its own apply, in
  `container diff` and in the log, but not in `node get` / `node list`.
- **The other CP → agent pushes do not have this check yet:** l4lb VIPs, the
  netdp declarations, and `dp_object`.
