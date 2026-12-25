# The l4lb's XDP program and its pin

dpagent attaches the balancer's XDP program to the interface through a BPF link, which
it pins as `link_xdp_<interface>` in its pin dir (`l4lb_object`'s `pin_dir`, or
`--ebpf-pin-dir`). It needs kernel 5.9 or later. In the file name a `.` of the interface
name is written `%2E`.

| what happens | the program |
|---|---|
| dpagent stops, crashes or is replaced | stays, and forwards with the config it had; the next dpagent swaps its own in |
| `node stop` while the balancer runs | comes off, and the pin goes |
| another tool attaches XDP to the interface | stays; the tool gets `EBUSY` |
| the interface is deleted and made again, or the link is detached by force | dpagent attaches it again within a second and logs the cause |
| reboot | gone, with the pin; attached again when the node starts |

If it cannot be put back, `stats` shows why in `xdp_attach_error`, and
`<data>/status.l4lb.json` in `degraded`. With a `bgp_speaker`, the node withdraws its VIP
routes while the program is off, and announces them again when it is back; `bgp_left_out`
says so. A link that was detached by force and is back at dpagent's next look, within a
second, does not change them, unless BFD is declared and its detection time is shorter: the
program answers BFD, so the router then ends the session itself.

At the start, dpagent takes off a program that somebody attached without a link. The
balancer does not start if another link holds the interface. That can be the balancer's
own, pinned in another dir: if `pin_dir` was changed while dpagent was down, remove the
pin in the old dir. A change while the balancer runs moves the pin.

## While dpagent is away

The VIP needs more than the program: each node behind the l4lb takes its packets only
while the control plane lists the l4lb as a front (netagent's tunnel, workloadagent's
allowlist). It lists an l4lb for 10 minutes after it last reported a running balancer,
whether dpagent restarts, stays down or fails to start the balancer. An l4lb that reports
`Stopped` is taken out within seconds. A restart of the control plane begins the 10
minutes anew: it keeps the list in `peering.l4lb-*.json` in its data directory. If such a
file is lost, the l4lbs that have not reported since the restart are not listed. Nor is one
that no control plane has seen running for 7 days: its address may be another machine's.

So an l4lb that is gone for good without having reported `Stopped`, also a
[retired](node-retire.md) one, stays listed for those 10 minutes, and a restart does not
shorten them. To take it out at once, stop the control plane, delete the l4lb's entry (its
common name and the object after it) from `members` in both `peering.l4lb-net.json` and
`peering.l4lb-workload.json`, and start the control plane. Delete the entry, not the file:
without the file, the other l4lbs are not listed either until they report.

The VIP is then not served by this l4lb, although its program is still there:

- from 10 minutes after dpagent went away, until the balancer runs again;
- if the control plane restarted while dpagent was away: for about 5 seconds from when the
  balancer starts, because it has no popcache backends yet. Ports with a route are not
  affected.

To take an l4lb out of service, give `node stop` and wait until `node list` says
`Stopped`, and a few seconds more, before you stop dpagent. Otherwise it stays listed for
the 10 minutes, and without the `node stop` its program stays until the pin is removed or
the host reboots.

A control plane from before c69ed48 does not keep those 10 minutes. It takes an l4lb off the
nodes as soon as its next pass finds dpagent away or its balancer not running, so the VIP is
not served from then until the balancer runs again. A restart of dpagent leaves a gap of a
few seconds around the start of the balancer. The l4lb forwards meanwhile, so none of its drop
counters rises; netagent on the nodes logs `Deleted iptun link` and then `Created iptun link`.
If `tcp_no_dest_entry_total` does rise, the new balancer started without popcache backends:
such a control plane sends them only once the balancer runs, and a dpagent from before 74d2ac7
does not take them from its checkpoint. Update the control plane.

## Taking the program off by hand

`ip link set dev <interface> xdp off` gets `EBUSY`.

- The balancer runs (`node list` says `Running`): `node stop`. Removing the pin does
  nothing then, dpagent pins the link again.
- It does not: dpagent is down, or was restarted and has not started the balancer (after a
  `node stop` given while it was down, for example, which leaves the program of the
  earlier dpagent on). Remove the pin: `rm <pin_dir>/link_xdp_<interface>`.

## Going back to a dpagent from before the link

Such a dpagent attaches without a link, so it cannot start the balancer while the pin is
there (`device or resource busy`). The old program goes on forwarding with the config it
had, and no longer follows changes. Between stopping the new dpagent and starting the old
one, remove the pin. The VIP is not served by this node from then until the old one has
started its balancer.

Going forward needs nothing. The first start replaces the program that the old dpagent
left, and the interface has no XDP for a moment.
