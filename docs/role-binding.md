# Giving an identity one more role

An identity has the role its certificate was enrolled for. A `role_binding` adds
another one, without a new certificate, and takes it back:

```
cli --resource role-binding --op apply --name rollout \
    --common-name deploy.manager.ca.admin.kscale.local \
    --grant-role node_drainer --expires-at 8h --reason "rolling update"
cli --resource role-binding --op list
cli --resource role-binding --op delete --name rollout
```

Only `admin` may apply and delete; `monitor` may read. A binding only adds: it cannot
take away the role in the certificate (revoke the certificate for that).

| Role | What it may do |
|---|---|
| `node_drainer` | `node` `list`, `get`, `drain`, `undrain`, for any node or all of them (`*`). Only a binding gives it. |
| `monitor` | Read almost everything, and write `agent/` entries of `agent_memory`. |
| `viewer` | List alerts and connections. |

`admin` cannot be granted, neither by `apply` nor by an entry that got into the control
plane's store another way: only a certificate makes an administrator. To add a narrow
role, name it in a policy (`access/defs/policy/`), run `./generate.sh`, and add it to
`grantable` in `service/rolebinding/service.go`.

To give a machine a narrow role instead of `admin`, issue its bootstrap token for the app
`metrics` and the domain `manager.ca.admin.<domain>`, enroll it under a name of its own
(`cli --role metrics --enroll-cn ...`), and bind the role to that name. Under these names
`metrics` allows nothing but asking who one is, so the binding is all the machine has.
(Enrolled as `monitor`, it could also read what a monitor reads, and the control plane
would count it among the monitoring agents.)

## When it takes effect

- **Apply**: at the next request, also on connections that are already up.
- **Delete, or the expiry**: the next request is refused. A connection that made any
  request while it held the role is closed too, so a stream it opened does not run on: at
  once after a delete, within seconds after the expiry. The client can connect again with
  the role of its certificate. The same happens when an apply gives the binding another
  identity or role. If the identity is the one you are using, your own connection is closed
  before the answer arrives, and the rest of a `--apply` document is not applied; `list`
  shows what is stored.

`expires_at` is a time (RFC 3339), a duration from now, or `never`. The control plane
deletes expired bindings.

In a document for `cli --apply`, write `never` or a time. A duration starts anew with
every apply, so a document applied regularly would keep a temporary grant for ever. Take
an entry out of the document once its time has passed: it is refused from then on, and the
apply stops there. That also goes for an old `--dump`.

## What to know before binding

- **The name is all that counts.** Whoever holds a bootstrap token for
  `manager.ca.admin.<domain>` chooses the name it enrolls under. A binding stays when a
  certificate is revoked or expires, and goes to whoever enrolls that name next: delete
  the bindings of an identity you take out of service.
- Only names under `manager.ca.admin.<domain>`, written in lower case, can be bound.
  Dataplane nodes cannot: the policies give the roles above nothing there.
- Every apply is in the control plane's log (`audit: change`) with the binding's name,
  the identity, the role and the expiry as it was given; a delete with the binding's name.
  The deletion of an expired one is such a record too, with `cause=expired` and no caller.
- A restored backup brings back the bindings it holds, those deleted since included.
- A control plane from before this resource keeps the bindings in its file but gives no
  one the roles.
