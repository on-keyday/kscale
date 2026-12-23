# When does a node remove container images?

The container runtime keeps every image it pulled. The workload agent removes the ones
that nothing uses, but only while the filesystem they are on is nearly full.

Every `--image-gc-interval` (default 5m, 0 = never) the agent looks at the filesystem on
which the runtime unpacks images. If `--image-gc-high-percent` (85) or more of it is in use,
it removes images until no more than `--image-gc-low-percent` (80) is, the one that has
been unused for longest first. It also stops once the sizes the runtime gives for the
removed images add up to what was needed, and goes on at the next look if that was not
enough. The flags are the node's own, because its disk is.

## What stays, however full the disk is

- The image of every CRI container of the runtime, running or not, also of containers that
  kscale does not manage. One started past CRI (`ctr run`) is not seen.
- The image of every declared container, also if it does not start or waits for a restart.
- The image of the last declaration that was healthy on the node, while a newer one is not
  yet: an update with a deadline goes back to it without the registry.
- An image that was in use, or came to the node, less than `--image-gc-min-unused` (10m) ago.
  The agent only knows what it saw at its looks: a use that began and ended between two
  is missed. A restart of the agent starts this time again, and the order is lost with it.
- An image without a registry digest, as one imported by hand (`ctr images import`) has
  none: it may be nowhere else.
- What the runtime has pinned, such as its sandbox image.

Before the agent has a set of containers from the control plane, or has restored one, it
removes nothing.

Once a new version has been healthy, the one before it is an unused image like others.
Going back to it by hand then needs the registry if the disk was nearly full in between.
**An image pulled by hand for later is removed too**, if the runtime's CRI pulled it
(`crictl pull`) and it is not declared.

If the disk is full of something else, the agent removes all the images it may and logs
`no more images can be removed for now`.

## Metrics

On the node's `/metrics`, with the prefix `ksdk_workload_image_`:

| metric | meaning |
|---|---|
| `fs_capacity_bytes`, `fs_available_bytes` | the images' filesystem, which may be another than `/`. No series: not known |
| `gc_removed_total`, `gc_removed_bytes_total` | images removed since the agent started, and their size as the runtime gives it (containerd: compressed). The space that became free differs |
| `gc_remove_failures_total` | removals the runtime refused or did not answer. They are tried again at the next look |
| `gc_ok` | 1 if the last look was complete and is recent. At 0 nothing more is removed; the agent logs why when that begins. It is also 1 while the agent waits for its first set of containers and so removes nothing |

The share in use, as the agent compares it:

    100 * (1 - ksdk_workload_image_fs_available_bytes / ksdk_workload_image_fs_capacity_bytes)

The directory of the images may be closed to the agent's user. The agent then measures the
nearest directory above it that is not, unless another filesystem is mounted in between:
`gc_ok` is 0 in that case.
