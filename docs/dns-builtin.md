# The built-in DNS server

`dnsagent --backend builtin` is itself an authoritative server for one zone,
`dns_config`'s domain. The domain resolves to every IPv4 `vip`, except one that no l4lb
serves while another is served ([dns-vip-health.md](dns-vip-health.md)). An IPv6 VIP is not
published: a query for AAAA gets "no such data", not a timeout. Until the agent knows a
VIP, a query for the domain's address gets SERVFAIL, so that resolvers ask another
nameserver.

**Open the port (default 53) for UDP and TCP.** The agent does not start if it cannot
listen on both.

## Declare the nameservers

Run a `dnsagent` on two or more nodes that do not fail together (RFC 2182), and declare
them, one entry per address:

```
cli --resource dns-config --op apply --name default --domain example.com --port 53 \
    --nameservers ns1.example.com=192.0.2.53,ns2.example.com=198.51.100.53
```

`apply` replaces the whole entry: give the fields that you had set as well. At the
registrar, or in the parent zone, enter the same names and addresses.

- The first one is also the primary in the SOA record.
- A nameserver outside the zone stands without an address (`ns.example.net`); one given
  for it is ignored.
- Nodes do not copy the zone from each other. The control plane pushes it to each, and
  there is no zone transfer (AXFR and IXFR are refused).
- Emptying the field leaves the nameservers as they are until the agent restarts. Another
  domain without the field drops them.
- An agent with the Cloudflare backend ignores the field.
- An agent from before this field does not read a record with nameservers in it: after
  going back to one, a node that restarts without the control plane does not answer
  ([restart-without-control-plane.md](restart-without-control-plane.md)).

Without a declaration, the zone names `ns1.<domain>` and has no address for it. Such a
nameserver is listed in the node's stats as `nameservers_without_address`, and the agent
logs a warning. Queries for its address get SERVFAIL: to say that the name has none would,
once cached, make resolvers forget the address that the parent zone gives.
