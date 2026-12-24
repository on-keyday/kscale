# The public name on Cloudflare

With the Cloudflare backend (the default), a running `dnsagent` keeps an A record of
`dns_config`'s domain for every `vip`, and removes the record of a deleted one.

- **Every IPv4 VIP is published**, except one that no l4lb serves while another is
  served ([dns-vip-health.md](dns-vip-health.md)): its record is deleted, and created
  again when it is served. A VIP applied for a test gets an A record under the public
  name too, and clients are sent to it until it is deleted (and up to 5 minutes longer,
  the TTL). There is no switch to leave one out. An IPv6 VIP is not published.
- **Only kscale's own records are deleted:** type A, named exactly the domain, with
  the comment `Created via kscale`. Editing that comment takes a record out of
  kscale's hands.
- **Otherwise only `vip delete` withdraws a VIP.** One that the control plane merely does not
  know, because it lost its state, keeps its record. The drift warning for `vip` names
  such a VIP; apply it and delete it again to withdraw it. A dns node that was away or
  stopped when a VIP was deleted withdraws it when it is back.
- **Stopping the agent leaves the records.** To take the name down, delete the VIPs
  while the agent runs.
- **An agent without a connection to the control plane writes nothing:** another
  agent of the same name may have published something newer.

Is it published? `vip list` shows a dns node in `applied_on` once the zone was seen
to have the record. If Cloudflare refuses, `vip apply` returns the error. `vip delete`
does not: look at the dns node's `reconcile_errors`, which says within half a minute
that a running agent cannot bring a change to the zone (of the VIPs, the token or the
domain). What goes wrong without a change here, such as a token revoked at Cloudflare,
shows only when the agent next looks at the zone, which it does every 10 minutes, to put
back what somebody else removed. A stopped agent takes a change without an error and
publishes it when it starts. A running one tries again by itself, and says Running
meanwhile: Running does not mean that the name is published.

After a change of `dns_config`'s domain or zone, the records of the old name stay, and
kscale no longer looks after them: delete them by hand.

**Deleting `dns_config` leaves the records too.** The agents are not told: one that runs
keeps the domain, zone and token it has, and goes on publishing and withdrawing VIPs with
them. Once it restarts it has no zone and no token and cannot start, so nothing looks after
the records any more. To take the name down, delete the VIPs first, while an agent runs, or
delete the records by hand.

**The API token:** a `dns-config` apply without `api_token` keeps the stored one, and says
so (`secret_status`: `api_token=kept`; `api_token=none` means that none is stored). To take
it out of the control plane, delete the entry and apply it again without the token. Agents
that run keep the token until they restart, and older backups of the control plane still
hold it, so revoke a leaked token at Cloudflare. An agent that restarts while the entry has
no token cannot start (`api token is not set`): the records stay as they are, and VIPs are
neither published nor withdrawn. Apply the entry with a token, then run `node start` for the
node: after a few failed starts the control plane does not try again by itself.

**Upgrade:** an agent from before this behaviour deletes records whose name ends with
the domain, whoever made them: all of them at `node stop`, and at its start those that
are not the last VIP it was sent. So do not stop, start or restart an old agent: replace
the binary, then restart the process. An upgraded agent of the same name puts its own
records back within 10 minutes, but not those of others.

**Going back** to such an agent starts it, with the same loss, also when a release tool
does it because the new one failed. Before the upgrade, export the zone's records if any
that kscale did not make end with the domain.

**Upgrade the control plane first.** One from before this behaviour does not tell the
agent about deleted VIPs: after a VIP is replaced, both stay published, the dead one too,
until the control plane is upgraded and the old VIP is applied and deleted again.
