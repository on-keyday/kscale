# The public name on Cloudflare

With the Cloudflare backend (the default), a running `dnsagent` keeps an A record of
`dns_config`'s domain for every `vip`, and removes the record of a deleted one.

- **Every IPv4 VIP is published.** A VIP applied for a test gets an A record under
  the public name too, and clients are sent to it until it is deleted (and up to 5
  minutes longer, the TTL). There is no switch to leave one out. An IPv6 VIP is not
  published.
- **Only kscale's own records are deleted:** type A, named exactly the domain, with
  the comment `Created via kscale`. Editing that comment takes a record out of
  kscale's hands.
- **Only `vip delete` withdraws a VIP.** One that the control plane merely does not
  know, because it lost its state, keeps its record. So does a VIP deleted while a
  dns node was away or stopped, if the control plane restarts before that node has
  withdrawn it. The drift warning for `vip` names such a VIP; apply it and delete it
  again to withdraw it.
- **Stopping the agent leaves the records.** To take the name down, delete the VIPs
  while the agent runs.
- **An agent without a connection to the control plane writes nothing:** another
  agent of the same name may have published something newer.

Is it published? `vip list` shows a dns node in `applied_on` once the zone was seen
to have the record. If Cloudflare refuses, `vip apply` returns the error. `vip delete`
does not: look at the dns node's `reconcile_errors`, which says within half a minute
that a running agent cannot bring the zone up to date, whatever the cause (a new token
or domain as well). A stopped agent takes a change without an error and publishes it when
it starts. A running one tries again by itself, and looks at the zone every 10 minutes
to put back what somebody else removed.

After a change of `dns_config`'s domain or zone, the records of the old name stay, and
kscale no longer looks after them: delete them by hand.

**Upgrade:** an agent from before this behaviour deletes records whose name ends with
the domain, whoever made them: all of them at `node stop`, and at its start those that
are not the last VIP it was sent. So do not stop, start or restart an old agent: replace
the binary, then restart the process. An upgraded agent of the same name puts its own
records back within 10 minutes, but not those of others.
