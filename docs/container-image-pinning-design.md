# Design: the control plane pins images to digests

Status: a proposal, not built. What exists: each node reports what it runs, and a
digest can be declared by hand ([container-image-digest.md](container-image-digest.md)).

The aim: a declaration may say `web:1`, and all its nodes run the one image that the
tag named when it was declared, until someone asks for a newer one. An image that is
too large is refused before a node pulls it.

## What there is to build on

- The control plane talks to no registry. The only connection it opens to the outside
  is to the ACME server, when certificates are obtained. An installation may well have
  a control plane without a way out.
- The nodes must reach the registry in any case: containerd pulls there, with its own
  mirror configuration, which kscale does not know. They pull without credentials.
- An agent takes a digest as `image` already. No new spec field is needed, so nothing
  is withheld from older agents (`protobuf/proto/workload_service.md`).
- An agent does not pull an image it has. For a digest that is always right.
- The control plane knows each connected node's architecture, disk size and disk usage
  (`HostSpecStat`, `HostRealtimeStat`).

## Who looks up the tag

| | for | against |
|---|---|---|
| 1. The control plane, over the OCI distribution API | One answer for all nodes, before any node changes. Has the manifest, so the size too. Works with no node connected | A new way out for the control plane, and requests to hosts that the caller of apply names (SSRF). Needs the registry credentials. Does not see the nodes' mirrors |
| 2. One node's agent, on request | The way to the registry exists already. The control plane stays closed | A compromised node picks the image for all others. Needs a connected node at apply. containerd has no call for "look up, do not pull", so the agent needs a registry client as well |
| 3. The first node that pulled reports the digest, the others get it | No registry client at all | As 2, and the others must wait for the first; if it fails, who is next? The size is known after the pull |
| 4. The operator's tool (`cli --apply`), which writes the digest into the declaration | Nothing changes in the control plane; the document in version control says what runs | Every client that applies has to do it. The tag is lost, or kept in a comment |

**Proposed: 1, only for registries that are declared.** One trusted place decides,
and it is the one that already decides everything else about a container. 2 and 3 let
a node choose what the other nodes run, which no node can do today. 4 works now, by
hand, and stays possible beside 1: an `image` with a digest has no tag to look up.

A new resource, say `image_registry`, declares a host the control plane may contact, with an
optional user and a `workload_secret` for the password. An image from any
other host is sent as declared, as today. This keeps a control plane without a way out
working, and bounds the SSRF: requests go over HTTPS to declared hosts only, redirects
and the token server of the registry included (that one is often another host and must
then be declared too).

## What is stored, and when it is looked up

- `resolved_image` (`repository@sha256:...`) and `resolved_at` in the container
  entry, read-only. What the nodes are sent is `resolved_image`, or `image` if it is empty.
- apply looks the tag up if `image` is new or changed. An apply with the same `image`
  keeps `resolved_image`: deploy tooling applies the whole inventory again and again, and
  that must neither update anything nor need the registry.
- `container resolve --name web` looks it up again: the only way a moved tag gets to
  the nodes. It gives the entry a new revision, so `update_deadline` applies to it as
  to any update. If the digest is the same, nothing changes.
- A restart of the control plane, a reconnect and a new node look nothing up. They
  use what is stored.
- Turning the feature on changes no running container: `resolved_image` is empty until
  the next apply that changes `image`, or the next `resolve`. Setting it recreates the
  container on every node, because the node sees another `image`.
- `container diff` compares a node's image with what it was sent. The line about nodes that
  differ then only comes up for containers that are not resolved.

The digest is computed from the manifest's bytes. The `Docker-Content-Digest`
header is not relied on: a client that uses it has to check it against the body anyway.
The body is read up to a limit (4 MiB). For a multi-platform image the
digest is the index's, so that each node takes its own platform from it. An apply is
refused if a connected target node's platform is not in the index.

## When the registry does not answer

| answer | apply with a new or changed `image` | `resolve` |
|---|---|---|
| no connection, timeout, 5xx, 429 | refused: "registry not available, try again or declare a digest" | error, the digest stays |
| 401, 403 | refused: credentials | error, the digest stays |
| 404 | refused: no such image | error, the digest stays |
| not a manifest, digest does not match | refused | error, the digest stays |

A refused apply stores nothing; what runs goes on running. The alternative on a
registry failure is to store the tag and look it up later. It keeps apply independent of
the registry, but the nodes would run the unpinned tag meanwhile, or nothing, and a background
retry would change the image at a time nobody chose.

HeteroCloud-Flash falls back to its last verified result, but only when the registry
is unavailable, never when it refuses. It has to because it inspects the image again
while reconciling. Here only apply and `resolve` ask, and what they found last is what
is stored, so no such fallback is needed. The distinction still matters for the
message: only the first row is worth a retry.

Kubernetes looks up the tag on each node (`imagePullPolicy: Always`), which does not
make nodes agree, and leaves pinning to the author of the manifest.

## Size

The manifest has the size of the configuration and of each layer as they are
transferred, which for the usual layers means compressed.

- `image_max_bytes` on the container: apply is refused if the sum is larger. 0 = no
  limit. For an index: the largest of the platforms of the target nodes, or of all Linux
  platforms if a node's is not known. A check in the control plane only, so it is not sent to the agent.
- Against the node: apply warns, as `capacity_notes` does, if the sum is more
  than the free disk of a target node. A warning, because the numbers are not exact:
  containerd keeps the layers both compressed and unpacked, the unpacked size is not
  in the manifest, and layers that the node already has are counted again.

Neither holds back a pull later, when the disk has filled up meanwhile. That needs a check by
the agent before it pulls, and the removal of images no container uses, which is
a separate piece of work: today nothing removes them, and pinning makes more of them, since
each update leaves the image of the digest before it. It must spare the image of the last healthy
declaration (`workload/rollout.go`).

An image that is not resolved (a registry that is not declared, or a digest
declared by hand) has no known size. With `image_max_bytes` set, the manifest of a
declared digest is fetched too, for the size alone, and an image of an undeclared registry is refused.

## Credentials

- The control plane uses them for the look-up. It sends the password to the declared registry
  and token server only.
- The nodes need them for the pull: CRI's `PullImageRequest` has an `auth`. They go the
  way of the other secrets: in `ApplyContainers`, only to a node with a container from that registry.
  A new field in the container spec would name the registry, and then agents that lack
  it do not get the container.
- The agent's restore record would hold them, as it does the other secrets
  (`workload/record.go`): otherwise an agent that starts without the control plane could
  start only what it has already pulled.

Without credentials (public images) none of this is needed, so it can come last.

## Order

1. `image_registry` without credentials, look-up at apply, `resolve`.
2. `image_max_bytes` and the warning about the disk.
3. Credentials, in the control plane and in the agent.
4. Removal of unused images on the node; independent of 1 to 3, and more urgent once 1 is in use.

Not covered: signatures (who built the image). A digest says that the nodes run the
same image, not that it is the right one.

## References

- OCI distribution spec: https://github.com/opencontainers/distribution-spec/blob/main/spec.md
- OCI image spec, descriptors: https://github.com/opencontainers/image-spec/blob/main/descriptor.md
- Registry token authentication: https://distribution.github.io/distribution/spec/auth/token/
- Kubernetes, images: https://kubernetes.io/docs/concepts/containers/images/
- IPA-CyberLab/IPA-RS-HeteroCloud-Flash, `src/image.rs`
