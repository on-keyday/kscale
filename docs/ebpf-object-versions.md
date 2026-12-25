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
to compare with. `--op download` has the content (admin, like the rest of `cplane-file`):

    cli --resource cplane-file --op download --file-name <file> --output <new file>

It saves the current content, or with `--sha256 sha256:<64 digits>` that version, current or
previous. The new file is there only if all of the content arrived and matches its digest;
otherwise, and when it is refused, `cli` exits 1.

If a node could not run the selected object, `loaded_objects` goes on to say what runs. The
refused one, by file, reason and digest, is

- for an l4lb, in `refused_objects` next to it;
- for a workload node, in the error of its `dp_object` or `workload_netdp_object` in
  `reconcile_errors` of `node list`. An object of the deprecated `workload_netdp_object`
  that is refused when its file arrives is only in the agent's log until the next push.

## Before an agent is replaced

An agent refuses an object of a layout it does not know. To learn that beforehand, download
the object that the nodes have selected and ask the new binary, on any machine:

    workloadagent --check-object <netdp.o>
    dpagent --check-object <lb.o> --crypto-bin <init_crypto.o>

It exits 0 if it can drive the objects and 1 with the reason if it cannot. It loads nothing,
so the kernel's verifier may still refuse them on the node.

The file to download is the one that the `files` of the node's `dp_object`
(`<role>=<cplane_file>`) or the `cplane_file` of its `node_file` names. A name that a
`dp_object` uses keeps its content. Under any other name it can change after the download:
compare the digest that `cli` printed with `--op get` again right before the rollout.

## Alerts

In `cli --resource alert --op list`, in the control plane's log, and told by nodewatch:

| kind | what it means | what to do |
|---|---|---|
| `object_outdated` | a node runs another content of the selected file than is declared for it: the `cplane_file` that its `node_file` or `dp_object` names. An l4lb loads the new one at the next push of `l4lb_object`, which every reconnect makes, or when it starts. A workload node loads it when it arrives, so there it did not load | l4lb: apply `l4lb_object` again to load it now, or upload the content that is meant to run. Workload node: see why in the log of its agent |
| `object_mismatch` | nodes run different contents under one name, and none is declared. For an embedded object: their agents are of different builds | bring the nodes to one version |
| `reconcile_error` | with `l4lb_object:`, `dp_object:` or `workload_netdp_object:`, the selected object was refused. The node then has neither of the other two for it | see the reason in the message |
| `object_reverted` | a `dp_object` with `confirm_within` was not confirmed on the node in time: it went back to what it ran before, or tries to | see [dp-object-trial.md](dp-object-trial.md) |

nodewatch tells of the first two only when they have lasted for 15 minutes: nodes are
updated one after the other, and `l4lb_object` is applied after its file was sent.

Nodes that are declared different contents of a file, to try a new one on some of them, are
each compared with their own. Nodes that run files of different names are not compared, nor
is a node that is not connected.
