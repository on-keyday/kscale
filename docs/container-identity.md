# The identity of a container

A container can have a client certificate of its own for the control plane. It is
short-lived, it is made on the node, and nobody has to store or rotate it.

```
container apply --name web --node workload/w1 --image registry.example/web:1 \
  --identity_dir /run/kscale --egress '["udp:203.0.113.10/32:9443"]' --network pod --restart always
```

`identity_dir` is a directory in the container. The agent mounts it read-only with
one file in it, `client.container.boot`: the certificate, its key and the CA
certificate. It is the file every kscale client keeps its enrollment in, so in the
container this works without a token:

```
cli --addr 203.0.113.10:9443 --data /run/kscale --role container --resource container --op get --name web
```

- **Read the file again for each connection.** It is replaced every 15 minutes; the
  certificate is valid for one hour. A connection ends when the certificate it was made
  with expires.
- The container cannot renew the certificate itself. The control plane refuses it, so a
  stolen copy is of no use after its hour.
- The container's name must be a DNS label (lower-case letters, digits, hyphens).
  `identity_dir` must not overlap a volume or a secret file.
- A pod-network container reaches the control plane only if its `egress` says so.
  `identity_dir` opens nothing.
- Every process in the container can read the file, as with `secret_files`. The certificate is
  not bound to the node or to an address: whoever has a copy can use it from anywhere, until
  it is replaced and the new one used, or for its hour at most. So it is as good as the
  weakest process in the container, and a policy that gives containers more rights gives them
  to such a copy too.
- Changing `identity_dir` recreates the container. Replacing the certificate does not.

## What it may do

Get its own declaration (`container get` with its own name). Everything else is refused:
other containers, every list, every change, and all that hands out or changes a credential
(`workload-secret`, `bootstrap-token`, `role-binding`).

The declaration has no field for more rights. A right for containers is a policy that names
the authority `container` and the role `container` (`access/defs/policy/container_self.json`
is the example). `role-binding` takes only names under `manager.ca.admin`.

## Its name

`<container>.<node name>.container.<domain>`, for example
`web.w1.workload.dp.system.container.kscale.local`. A container declared for several nodes
has one certificate per node. `certificate list` shows them. `authority list` does not, so
that a dump does not declare them.

## When it ends

The control plane revokes the certificate, and closes the connections made with it, when

- the container is deleted, moved off the node, or declared without `identity_dir`: at once,
  before the container is stopped, so it cannot use it while it shuts down;
- the node's own certificate is revoked (`expected-node retire`): within a minute. Nothing
  new is issued on that node from then on;
- the container has exited and its `restart` leaves it so: at the next replacement, within
  about 15 minutes.

`certificate delete` revokes it too, but a container still declared gets a new one at the next
replacement. To withdraw an identity, change the declaration.

A certificate that could not be delivered or replaced is tried again every minute, without
sending the node its containers again and without holding up those of other containers. Until
then `node get` shows the reason as a `container_identity` reconcile error of the node.

## When the control plane is away

A running container keeps its certificate until it expires, at least 45 minutes after the
control plane was last there. After a reboot of the node the file is gone (it is on a tmpfs),
and the container is not created until the control plane is back: `container diff` says
`Container/IdentityMissing`. Containers without `identity_dir` start as before
([restart-without-control-plane.md](restart-without-control-plane.md)).

A failed update with `update_deadline` does not go back to a declaration with an identity if
the current one has none.

**An older control plane** (a rollback) refuses these certificates, for a connection as for a
renewal, so none of them outlives its hour or its container there. Containers have no access
to the control plane until the upgrade, or, if that version has `identity_dir` too, until it
has issued new ones, which it does when the nodes connect. Back on this version, only the
certificates it issues itself are accepted; each node gets them when it connects.

An agent that does not know `identity_dir` does not get the container (`container diff` says
`withheld`): update the agents first.

## Not there yet

- Services other than the control plane cannot check the identity: it is a certificate for
  kscale's own transport.
- Issues and revocations are in the control plane's log, not in an audit record.
