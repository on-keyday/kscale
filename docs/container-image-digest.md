# Which image does a container run?

A tag such as `web:1` is a name that the registry can point at another image at any
time. Each node looks it up when it pulls, and it does not pull an image it already
has. So nodes with the same declaration can run different images: one pulled before
the tag was moved, and one after (a new node, or one whose image was removed).

## Seeing it

`container --op get` and `--op list` have the image of each node in `images`:

    s1.workload...: registry.example/web@sha256:9f2c...
    s2.workload...: registry.example/web@sha256:41d0...

`container --op diff` (and `drift` in `get`) has one line for a container whose nodes
differ:

    web: image registry.example/web:1 is not the same on all nodes: registry.example/web@sha256:41d0... on s2...; registry.example/web@sha256:9f2c... on s1...

- The digest is that of what the tag led to. For a multi-platform image that is its
  index, so nodes of different platforms have the same one.
- `image ID sha256:...` appears instead if the node no longer has the image that the
  container was made from, or the runtime did not answer about the container. It names the image's configuration, not something that can be pulled.
- `unknown (not reported by the node)`: the node's workload agent predates the
  report. The node is left out of the comparison.
- Two nodes count as the same if they have the same digest or the same image ID, or
  if other nodes connect them that way. Two of one architecture must agree themselves.
- An image that a node pulled under several digests (an index was pushed again with
  this platform's image unchanged) is reported with one of them, unless the digest is declared.
- `get` and `list` wait up to 5 s for a connected node that does not answer. It then has
  an `ERROR` line.
- The lines are in the order of the node names, whatever order the nodes connected: one
  unchanged fleet answers the same way every time, so an answer can be compared with the
  one before.
- Only nodes that are connected are asked. What the registry has now is not looked at:
  no line means that the nodes agree, not that they are up to date.

## Making the nodes agree

Declare the digest. `images` has it in the form that `image` takes:

    container --op apply --name web --node workload --image registry.example/web@sha256:9f2c... ...

(with the other fields as declared). Every node then runs that image, whatever
happens to the tag. This recreates the container on each node, also on those that
already run this image, because the declaration changed. To update, declare another
digest. The registry must keep it: some delete an image that no tag names, and a node
that does not have it yet can then not pull it.

Having the control plane look up the digest is designed, not built:
[container-image-pinning-design.md](container-image-pinning-design.md).
