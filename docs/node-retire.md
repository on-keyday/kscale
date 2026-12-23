# Taking a node out of service

```
cli --resource node --op drain --common_name <cn>            # optional: move its traffic first
# stop the agent on the node
cli --resource expected-node --op delete --common_name <cn>
```

`expected-node --op delete` removes the node from the declared inventory and revokes its
certificate. Its connections to the control plane are closed at once, and the certificate
neither connects nor renews any more, expired or not. Deleting an entry only to declare it
again therefore cuts the node off as well. This also holds for a delete that
`cli --apply --set` makes because the document no longer has the entry.

- **Bringing it back**: declare it again, create its authority again (`authority --op
  apply`; a control plane restart drops that of a name without a certificate), issue a
  bootstrap token, and enroll it as a new node. A control plane backup from before the delete also has the certificate.
- **The agent**: it keeps running what it has until it is stopped. The control plane can
  no longer stop it, so stop it before the delete.
- **An unused bootstrap token** is not revoked: a token belongs to a dataplane type, not
  to a node. One issued shortly before can still enroll the name until it expires.
- **If the revoke fails**, the declaration stays. Run the same command again.
- **A name with neither a declaration nor a certificate** is an error.
- Only names under `dp.system.<domain>` have a certificate revoked. An entry with another
  name is just removed.

## A node that is connected but not declared

nodewatch reports it (`undeclared`). It may have been retired before the delete revoked
certificates, or enrolled again with a leftover token, or nobody declared it. Run the
delete above for a node that should be gone (it works without a declaration), or `apply`
one that should be there.

Nothing is reported while the inventory is empty. `node start` and `node stop` on an
undeclared node declare it; `node drain` does not. A node that holds a valid certificate
but is not connected is not reported: compare `cli --resource certificate --op list` with
the inventory once, for the nodes retired earlier.
