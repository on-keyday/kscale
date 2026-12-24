# Taking a node out of service

```
cli --resource node --op drain --common_name <cn>            # optional: move its traffic first
cli --resource node --op stop --common_name <cn>             # l4lb: its program outlives the agent
# l4lb: wait until `node list` says Stopped, and a few seconds more
# stop the agent on the node
cli --resource expected-node --op delete --common_name <cn>  # out of the declared inventory
cli --resource expected-node --op retire --common_name <cn>  # revoke its certificate
```

After `retire` the certificate neither connects nor renews, expired or not. The node can
come back only by being enrolled again, which takes work at the node.

`retire` is the only operation on the inventory that revokes. `delete` does not, whether
you run it or `cli --apply --set` does because a document no longer has the entry: until
the `retire`, the node goes on connecting, and applying the entry again declares it again
(its run-state and maintenance state are lost, see the end). A set refuses a document
that would delete all its node declarations at once.

`retire` revokes nothing and fails when

- the name still has a declaration. A mistyped name that is another node's stops here;
- nothing is declared at all, so that the check above says nothing. `--force true` revokes
  anyway;
- the node is connected (a control plane that has just started may not know it yet). Stop
  its agent first: afterwards the control plane cannot, and it keeps running what it has.
  If the agent cannot be stopped (the node is not yours any more), `--force true` revokes
  and closes its connections. For an l4lb, the other nodes still take tunnelled packets
  from its address for up to 10 minutes after that, which start anew if the control plane
  restarts ([how to end it at once](l4lb-xdp-link.md#while-dpagent-is-away));
- the name is not one under `dp.system.<domain>`, or has no certificate. Names are compared
  exactly, upper and lower case included.

**Bringing it back**: declare it, create its authority again (`authority --op apply`; a
control plane restart drops that of a name without a certificate), issue a bootstrap token,
and enroll it as a new node.

An unused bootstrap token is not revoked: it belongs to a dataplane type, not to a node,
and can enroll any name of that type until it expires. `bootstrap-token --op list` shows
the unused ones; `--op revoke --id <id>` revokes one ([bootstrap-token.md](bootstrap-token.md)).

## A node that is not declared

The control plane raises the alert `undeclared_node` for a node that holds a certificate
but is not in the inventory, connected or not; nodewatch sends it to the operator
(`undeclared`). So a delete without its `retire` shows. Either declare the node or retire
it.

Neither says anything while no entry was written by `apply`: a node missing from entries
that only `node start` or `node drain` made is nothing unusual. The same goes for an
inventory whose entries were all deleted. `node start` and `node stop` on an undeclared
node make an entry that counts for that node.

## Clearing the desired run-state

`node start` and `node stop` set `desired_run`; to have the control plane manage neither,
delete the entry and apply it again. The certificate and the connection stay. The
maintenance state (`node drain`) goes with the entry too.
