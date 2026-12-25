# Which VIPs the public name resolves to

The control plane has the dns nodes, of both backends, answer with the IPv4 VIPs that an
l4lb serves, and leave out the others until one does. An l4lb serves a VIP when

- it is connected to the control plane and its balancer runs,
- the balancer has the VIP. **It holds one per address family**, the one it was told last:
  of two IPv4 VIPs, all l4lbs serve the same one, and the name stops resolving to the
  other, and
- it announces the VIP's route, if a `bgp_speaker` is declared for it.

`vip get` and `vip list` give the reason in `dns_withheld`. It is empty for a VIP that is
not left out.

- **A VIP is left out only while another one is served.** With none served the name
  resolves to all of them: what the control plane does not see may work all the same.
- **It takes a minute** without an l4lb that serves the VIP until it is left out, and a
  minute of being served until it is back (at once, if no other is served). Resolvers keep
  an answer for the TTL on top: 1 minute (built-in), 5 minutes (Cloudflare).
- A new VIP is published at once, and has that minute to be served.
- After the control plane starts, the dns nodes keep what they have for a VIP not yet seen
  to be served, for a minute. Without a connection to the control plane they keep the last
  answer.
- The nameservers, their addresses, the SOA and the ACME challenge are never left out: the
  parent zone names the same nameservers, stopped or not.
- Whether the backends behind an l4lb work is not looked at: all VIPs lead to the same ones.
  An l4lb with a `bgp_speaker` that has no backend at all announces no route, so it counts as
  not serving.
- An l4lb with a BGP session that is down counts as not serving, even if the router also has a
  static route to it.
- An l4lb agent from before this behaviour reports every VIP it was told, so none of them is
  left out while it runs. A dns agent from before `SetVips` does not leave any out.
