# Which eBPF objects the nodes run

A declaration names a file. What is in the file, and what a node loaded from it, can be
something else. The l4lb and workload nodes report the content they run, by its SHA-256, in
`loaded_objects` of their stats (`cli --resource stats --op get --common_name <node>`):

    balancer/lb=lb.o@sha256:9f2c41d07a3e

This is `<slot>/<role>=<file>@sha256:<first 12 digits>`. The l4lb's are `balancer/lb` and
`balancer/crypto`, a workload node's is `netdp/main`. The file is `embedded` or
`embedded:netdp.o` for an object that is built into the agent. A datapath that a workload
agent took over from an earlier one, `pinned:<dir>`, has no digest.

`cli --resource cplane-file --op get --file_name <file>` has the digest of an uploaded file,
to compare with.

If a node could not run the selected object, `loaded_objects` goes on to say what runs. The
refused one, by file, reason and digest, is

- for an l4lb, in `refused_objects` next to it;
- for a workload node, in the error of its `dp_object` or `workload_netdp_object` in
  `reconcile_errors` of `node list`. An object of the deprecated `workload_netdp_object`
  that is refused when its file arrives is only in the agent's log until the next push.

## Alerts

In `cli --resource alert --op list`, in the control plane's log, and told by nodewatch:

| kind | what it means | what to do |
|---|---|---|
| `object_outdated` | an l4lb runs another content of the file that its `l4lb_object` selects than `node_file` has. It loads the new one at the next push of `l4lb_object`, which every reconnect makes, or when it starts | apply `l4lb_object` again to load it now, or upload the content that is meant to run |
| `object_mismatch` | nodes run different contents under one name, and `node_file` does not say which is right. For an embedded object: their agents are of different builds | bring the nodes to one version |
| `reconcile_error` | with `l4lb_object:`, the selected object was refused | see the reason in the message |

nodewatch tells of the first two only when they have lasted for 15 minutes: nodes are
updated one after the other, and `l4lb_object` is applied after its file was sent.

l4lbs that `node_file` gives different contents of a file, to try a new one on some of them,
are each compared with their own. Nodes that run files of different names are not compared,
nor is a node that is not connected.
