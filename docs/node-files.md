# Files the control plane keeps on the nodes

`node_file` and `edge_certificate` put files into a node's file store and keep them there.
A node is sent a file only if it does not hold it. Every 10 minutes each node is asked
again, and a file that was removed or changed there is sent again. An agent that predates
`HasFile` is left out of that: it is sent every file when it connects and when a declaration
changes.

## Who may write a declared file

Only the declaration. Whatever else writes the file is undone by the next check:

- `dp-file send`, `dp-file delete` and `acme obtain` refuse a file that a `node_file` or an
  `edge_certificate` keeps on the node, and name what declares it.
- An edit on the node itself is undone without telling whoever made it. The control plane
  logs `a file on the node was removed or changed there` with the node and the file, if the
  node was connected when it happened.
- Agents of several apps may share one file store. The control plane does not know which
  do, so it does not notice two declarations that meet there.

To change such a file for good, upload the `cplane_file` again. To edit it by hand, delete
the `node_file` first; the file stays on the node.

## Two declarations for one file

A file is known by the last path element of `save_as`: `x` and `dir/x` are one file.

- Among `node_file` entries the more specific `node` applies: a node, then
  `<dp_type>/*`, then `*`.
- Equally specific entries with different `cplane_file`s are an error of the node, unless
  they name the same one. Neither is sent, and the file stays as it is.
- An `edge_certificate` wins over a `node_file`, which is then in error on the popcache
  nodes: the file holds a private key and must not become readable for others.

`node_file apply` stores the entry and returns the error if a connected node has the
conflict. Any other node shows it when it connects. The other files of the node are
delivered in any case. As with every failed push, the node is not started while it has the
error (`node start --force` does).

## What a node without an error means

The files are in place with the declared content. It does not mean that they are in use:

- `node_file`: each reader loads a file in its own time. l4lb keeps the objects it runs until
  the next push of `l4lb_object`, for example.
- `edge_certificate`: the node is also told to load the certificates, after it was sent one,
  after it connects, and again until that succeeds. A failure is in `edge-certificate diff`.

A node that does not answer has an error that says so, and is asked again every 30 seconds:
for `node_file` after a minute per file (longer for a large one), for `edge_certificate` 30
seconds after the start of the push. For `node_file`, nothing else is sent to the node until
the request is answered or the node reconnects. An agent that predates `HasFile` is waited
for without a limit.
