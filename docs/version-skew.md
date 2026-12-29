# Mixed versions of the control plane and the agents

A rollout replaces one process at a time, so for a while the control plane and the agents
are different versions, and a rollback makes the same mix again. This is what a change to
kscale has to keep working in that time, and how to test it.

## What is supported

- **A release** is the commit a deployment runs. kscale has no version numbers.
- **Both directions, one release apart.** The control plane of a release works with the
  agents of the release before it, and the agents of a release with the control plane of
  the release before it. Agents of one release also work beside agents of the other.
- **"Works" means:** what was declared before the rollout keeps running, and nodes connect,
  report, restart and take pushes. A feature that only one side has does not work yet. It
  must then be refused or reported, not half applied.
- **The eBPF objects are a third side.** The l4lb's and the workload agent's are declared and
  delivered on their own (`dp_object`, `l4lb_object`), so an object can be of another release
  than both the agent and the control plane. The agent runs an object from before a feature
  without it, or refuses it and says so ([what the nodes run](ebpf-object-versions.md),
  [netdp.o](#the-workload-agent-and-netdpo)).
- **More than one release apart** is not supported. Often it works, because nothing removes
  old handling on a schedule, but nobody has tested it.

Both directions, unlike Kubernetes and Istio, where a node or proxy may not be newer than
the control plane: with one direction only, either the rollout or its rollback would be
unsupported.

## Order of a rollout

Agents first, then the control plane, then its other clients (nodewatch, metricsgw, katui,
the cli). An agent that is ahead gets no request it does not know. A control plane that is
ahead accepts declarations that its agents cannot apply yet, and a cli or katui that is
ahead has [a problem of its own](#known-exceptions).

A feature may need another order. Its document says so:
[dns on Cloudflare](dns-cloudflare.md) wants the control plane first.

To see what runs: `cli --resource cplane --op version` and
`cli --resource node --op list` show the commit of each process, and the Go version it was
built with.

nodewatch tells the operator when a rollout or rollback was left halfway: the nodes of
one dp type run different commits, and none of them changed its own for two hours. It does
not compare one dp type with another, or with the control plane. It counts the two hours in
memory: a restart starts them anew, and a nodewatch that runs once (`--interval 0`) never
tells of different commits.

It also tells of an agent (not of the control plane or its other clients) that was built
from a modified working tree, or with a Go that is no longer supported or lacks the latest
minor release. For the Go versions it reads `https://go.dev/dl/?mode=json` every 6 hours,
or every hour while that fails; `--go-releases-url=` turns that off.

## Rules for a change

The control plane calls the dataplane agents (and nodewatch, for its chat). nodewatch,
metricsgw, katui and the cli call the control plane. "Peer" is the other side in either case.

**Numbers.** Never renumber or reuse a field or enum number, and never change the type of a
field or the messages of an RPC. `./generate.sh` checks the change since the last commit
(`script/check_proto_compat.py`; `--base REF` checks since a release). When you remove a
field, reserve its number: nothing else stops a later change from using it again.

**A new RPC.** An older peer answers `Unimplemented`. Decide what that means, and write it
in the RPC's comment (the same check asks for it):

| What the call asks for | What the caller does on `Unimplemented` |
|---|---|
| Nothing: an empty set, a feature that is off | Success. The older agent already does that. An error here would keep `node_run` from starting the agent. |
| Something the agent cannot do | An error in the node's reconcile status, or the item withheld with the reason. Never success. See below for what the error does to a start. |
| A question whose answer decides what to send | Assume only what every older agent does (`Features`), or send nothing (`ObjectTrials`). |

An error in the reconcile status also keeps `node_run` from starting the node, so after a
rollback one declaration that the older agent does not know would keep all of the node
stopped. If the node is of use without the feature, record the error with `startableIfOlder`
(`source_block`, `bgp_speaker`): it is reported like any other, and the node starts. Hold the
start back only if the node would let through what the operator closed (`port_filter`) or send
traffic to the wrong place (`l4_route`).

`isUnimplemented` in `reconcile/` finds the existing cases. Any other error is not a sign of
an older peer: do not guess from it.

**A new field.** An older peer skips it without an error, and a field that an older peer
does not send reads as zero. So:

- Zero must mean what happened before the field existed.
- If the receiver may ignore the field without harm, nothing more is needed.
- If ignoring it runs something other than what was declared, the sender must know that the
  receiver has it. Ask first, as [ContainerSpec](../protobuf/proto/workload_service.md)
  does, or put it in a new RPC, which an older agent refuses.

An argument named `expect_*` in `resource.yaml` is a precondition of a write, and is of that
last kind. The generator gives its action a second RPC (`ApplyIf`, `DeleteIf`), and the
generated clients use it when a precondition is set. A client that calls the RPCs itself has
to do the same.

**Security.** A field that restricts, authenticates or protects is always of that last kind:
without it the receiver must not get the request. Do not make a check lenient because an
older peer lacks something ("no signature: accept"), since anybody can claim to be older.
If an older peer cannot pass a new check, add the check in two releases: one in which both
sides send what it needs, and the next that requires it.

**Removing.** Remove an RPC or field, or the handling of peers without one, only when the
release before no longer needs it. That takes two releases too.

**Stored state.** A rollback also reads what the newer version wrote. For the control plane
see the package comment of `desiredstate`.

## Known exceptions

- **An l4lb agent's restart under an older control plane.** A control plane from before
  c69ed48 takes an l4lb off the nodes behind it while its agent restarts, whatever version the
  agent is: new connections to the VIP fail for a few seconds, until its balancer runs again
  ([l4lb-xdp-link.md](l4lb-xdp-link.md#while-dpagent-is-away)). Here the control plane goes
  first; with the agents first, each replacement has that gap.
- **Source blocks.** An l4lb agent from before `source_block` starts and lets the blocked
  addresses through, those that a popcache module asked for too. `node list` and the apply of
  a `source_block` say so until the agent is updated.
- **What keeps an older l4lb stopped.** While a VIP has `port_filter` on, an l4lb agent from
  before it is not started: it would forward the closed ports. Nor is one from before
  `l4_route` while a route is declared: it would send the port to the popcache nodes. One
  that already runs goes on. Before rolling an l4lb back that far, take the declaration back,
  or start the node with `force=true`; either has the effect that the stop prevents.
- **BGP session protection.** `gtsm_hops`, `tcp_auth` and `tcp_auth_key` of `bgp_speaker` go
  to the agent as plain fields. An l4lb agent from before them runs the session without
  protection, and the push counts as successful. Update the l4lb agents before setting them,
  and check that `bgp_session` in the node's stats says `protected by`.
- **BFD.** `bfd_interval` and `bfd_detect_mult` are the same: an l4lb agent that has
  `bgp_speaker` but not BFD runs the session without it, and `bgp_session` then does not
  mention BFD.
- **VIPs in DNS.** A dns agent from before `SetVips` publishes one VIP, and only when it
  starts. The control plane records success and logs a warning, so a deleted VIP can stay in
  the zone.
- **Several VIPs of one address family.** A control plane from before
  [the standby](vip-standby.md) sends the nodes all of them, and they hold the one whose name
  sorts last, whichever was declared first. A rollback can so move the nodes, and the public
  name, to another VIP, and the upgrade back moves them again: delete those on standby before
  rolling back. The first upgrade changes nothing: the VIP that sorts last counts as declared
  first (an IPv4 VIP spelled `::ffff:a.b.c.d` is left out of this, and never on standby).
- **Deleted VIPs on the nodes.** An agent from before `RemoveVips` goes on serving a VIP that
  `vip delete` removed. The control plane records success and logs a warning: every VIP ever
  deleted is named again, and an error would keep such an agent from being started because of
  one it never had. The drift warning for `vip` names the nodes that still report it. The VIP
  goes when the agent is updated, if it was deleted under a control plane that remembers
  deletions; if not, apply it and delete it again.
- **An IPv6 VIP and a rollback.** A control plane sends an IPv6 VIP by `UpdateIpv6Vip` and
  withholds it from an agent without that: `vip apply` fails with the names of those nodes,
  though the VIP is stored and in use on the others, and `withheld_from` in `vip get` lists
  them. An l4lb that has the VIP sends its packets to the listed nodes too, where they are
  lost: update those agents, or delete the VIP. With an IPv6 VIP declared, update the agents
  before the control plane, or one that restarts in between does not get the VIP.
  Two cases get around the withholding. An older control plane sends the IPv6 VIP to every
  agent by `UpdateVip`: an older net agent can then take the IPv4 VIP off its node, and an
  older router agent remove the ACL entries for it. And an older net agent that finds the IPv6
  VIP in its checkpoint restores it when no control plane is reachable, with the same effect
  on its node. So delete the IPv6 VIP before rolling back either side.
- **Private files.** `SendFile.private` is a plain field too: an older agent writes a private
  key with the mode of any other file.
- **The digest of a file.** So is `SendFile.digest`: an older agent stores what it is sent
  without comparing it with the digest, and the push counts as successful.
- **A client whose key is in a TPM.** Its certificate has a P-256 key, which a control plane
  from before that kind refuses to connect. Update the control plane first; a rollback of it
  disconnects such clients until the upgrade ([node-key.md](node-key.md)).
- **The identity of a container.** A control plane from before the mark on these certificates
  refuses them: after a rollback the containers cannot connect to it, instead of renewing the
  certificates themselves ([container-identity.md](container-identity.md#when-the-control-plane-is-away)).
- **A newer cli or katui.** An older control plane drops the arguments it does not know and
  answers `ALLOWED`. Update the control plane before using a new argument. Preconditions
  (`expect_revision`, `expect_absent`, `expect_digest`) are no exception: a control plane
  without `ApplyIf` and its like refuses them, and nothing is written. Until it is updated,
  `--apply --set` fails, and so does nodewatch when it changes or verifies a note of its memory.
- **A cli, katui or nodewatch from before `ApplyIf`** sends preconditions by `Apply`. A control
  plane from before preconditions ignores them.
- **An older cli or katui, and the sources of an l4_route.** `apply` replaces the whole
  declaration. A client from before `allow_sources` and `deny_sources` does not send them, so
  applying a route with it opens the route to every source. Apply such a route only with a
  client that has them, and check with `l4-route get`.
- **An older cli or katui, and an l4_route whose nodes do not resolve.** `apply` stores it and
  succeeds with `apply_warnings`, which such a client does not show: it says only `OK`. Check
  with `l4-route diff`. Likewise for a container that a node was sent without the DNS names or
  IPv6 destinations in its `egress`, or whose `node` matches no declared or connected workload
  node: check with `container diff`.
- **An older control plane, and the sources of an l4_route.** After a rollback of the control
  plane a route that has them is not routed and not listed: its port goes to the popcache
  nodes from every source, which matters for a port they listen on (80, 443). An l4lb agent
  that is rolled back does the same if it restarts while no control plane is reachable. The
  upgrade brings the route back, unless a route declared meanwhile has its name or port; then
  the control plane drops it and logs that.
- **DNS names in a container's `egress`.** A workload agent from before them is sent the
  container without them. Before the control plane goes back as well, take the names out
  ([egress-by-name.md](egress-by-name.md#older-versions)). An agent that has the names but
  does not read AAAA records opens their IPv4 addresses only, and nothing reports it. Its
  update opens the IPv6 ones for the containers that declare names already.
- **IPv6 destinations in a container's `egress`.** The same, and take them out before both go
  back, or before an agent goes back that cannot reach the control plane
  ([egress-ipv6.md](egress-ipv6.md#older-versions)).

An l4lb agent or balancer object (`lb.o`) from before `allow_sources` and `deny_sources` is no
exception: under a control plane that has them it drops everything sent to the port of such a
route, from the allowed sources too, and `l4-route diff` says `withheld from`. A rollback of the
balancer object is therefore not refused, but takes those ports down until the upgrade; nor
does a start with such an object selected fall back to the embedded one. (The first agents that
had source policies did both: refuse the object, and fall back at a start.) If one of the ports
must stay up meanwhile, remove its sources first, which opens it to everybody. The dropped
packets count as `buggy_dest_ip_zero_total`, not as source policy drops.

## The workload agent and netdp.o

The object of the pod datapath is delivered through the control plane (`dp_object`, slot
`netdp`), so it can come from another commit than the agent. The agent checks it before it
loads it (`workload/netdp/object.go`):

- An object from before a feature loads, without that feature.
- An object is refused if a key or value that the agent reads or writes has another size, or a
  struct in it has a member in another place. The error of the push names the map and the
  member, and what the pods run on stays. A member that keeps its name, size and place but
  means something else (host instead of network order, another unit) passes: the object does
  not say so. Such a change needs a new map name.
- If the agent drives no datapath then (after a reboot, or when it cannot read what an earlier
  agent pinned), the object embedded in it runs instead. The push still fails, and every
  further push tries the selected object again.

`workloadagent --check-object <file>` makes the same check without loading anything
([ebpf-object-versions.md](ebpf-object-versions.md) has how to get the file that is selected).
`--check-object embedded` checks the embedded one, which is there if
`make -C workload/netdp/c embed` ran before `go build`, and also fails if that one was built
from older source and lacks a map, a program or a member. The kernel's verifier has the last
word on both. `<data>/status.workload.json` says what the agent runs. While no selected object
runs, its `refused_objects` has the one that did not load last, and why. That may be a passing
failure such as too little memory; the next push tries it again.

**Rolling the agent back.** If the older agent cannot read the pinned datapath of the newer
one and refuses the selected object too, its embedded object replaces that datapath. It waits
until the agent was told the node's containers, which it would otherwise all cut off; until
then no new container gets a network. Limits that only the newer object enforced end there:
`refused_objects` names the maps they were in, and so does the error of a push that made or
follows the replacement. To avoid it, select the older object before the rollback.

**`workload_netdp_object`** (deprecated) is not part of the `dp_object` set, and the agent is
not told when it is deleted. What runs for it, the object itself or the embedded one in its
place, runs on until a `dp_object` replaces it or the agent restarts. A restarted agent that
finds a pinned datapath and neither declaration fences the pods after ten minutes, the time it
leaves for a `workload_netdp_object` to arrive.

A struct of a map may gain a member in its padding, where 0 means "not known". Any other
change of its layout needs a new map name: a restarted agent takes pinned maps over by name
and size, and cannot see that a member moved.

## Testing it

The compose e2e builds one side from another commit:

```sh
cd e2e/compose
REL=<commit>  # the release that the deployment runs: cli --resource cplane --op version
E2E_CP_REF=$REL sh ./phase6_workload_pod.sh      # its control plane, this tree's agents
E2E_AGENTS_REF=$REL sh ./phase6_workload_pod.sh  # the other way round
```

Do not write `main` for the release: with `main` checked out, both sides are the same commit
(`build.sh` says so). All agents of a run are of one commit, with the eBPF objects of that
commit, so agents of two releases beside each other, or an object of another release than its
agent, are not tested this way. The usual phases run everything from
one build and cannot find these errors, so run both directions before a rollout, and for a
change to an RPC, to the stats or to what the control plane pushes. Run a phase that covers
the change, and `phase7_cp_restart.sh`, in which the agents connect twice. A phase that tests
a feature newer than the ref fails for that reason alone. `build.sh` has the details.
