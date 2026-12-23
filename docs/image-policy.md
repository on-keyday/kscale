# Which images may containers use?

By default a container can be declared with any image. An `image_policy` limits that:

```
image-policy apply --name ours --allow '["registry.example/team/*", "docker.io/library/redis"]'
```

As long as there is at least one policy, `container apply` refuses an image that no entry of
any policy allows. The refused declaration is not stored and no node gets it, so nothing is
pulled. What the container ran before goes on running.

## What `allow` takes

| Entry | Allows |
|---|---|
| `registry.example/team/app` | This repository, with any tag or digest |
| `registry.example/team/app@sha256:...` | This content only. The container must be declared with the digest too |
| `registry.example/team/*` | Every repository below `registry.example/team/` |
| `registry.example/*` | Every repository of the registry |

- Write names in full: `docker.io/library/nginx`, not `nginx`. The container itself may
  still say `nginx:1`. It is compared as containerd reads it.
- A tag is refused in `allow`. The registry can point it at another image.
- A container's image that could also be an image ID (only the characters 0-9 and a-f, such
  as `cafe`, or `sha256:...`) is refused while there is a policy: containerd would also look for
  an image on the node with that ID. Write `docker.io/library/cafe`.

## Containers that are declared already

A policy does not stop or change them. `image-policy apply` lists those that no policy
allows in `outside`, and `container diff` (and `drift` in `container get`) has a line for each:

    web image_policy: image docker.io/someone/web:1 is not allowed by any image_policy; it stays as declared, but its next apply is refused

nodewatch reports that line as it does other drift. Until the container is applied with
another image, or deleted, it is still made from the old declaration: again when it exits, and on a
node that is added and matches its `node`. The node's agent does not know the policies.
For the same reason a container with `update_deadline` can go back to an earlier image that
is no longer allowed.

Any apply of such a container is refused, also one that leaves the image as it is.
Deleting one of several policies can leave containers outside too. The delete does not
name them; `container diff` does.

## In a document for `cli --apply`

The entries are applied in the order of the document, and the apply stops at the first one that
is refused; the entries after it are not applied. So:

- Put the policies before the containers.
- A container outside the policies stops a document that has it, also the `--dump` of a control
  plane where it still runs. Only `--apply --set` leaves out entries that are unchanged.
  Bring the containers that `container diff` names in line before applying such a document.
- With `--set`, a document that has no image policy left is refused if the set still holds one, by
  `--plan` too, and nothing changes. The policies may only have been forgotten, or be missing from a
  `--dump` that could not list them, and without the last one every image is allowed. If that is meant, delete
  them first: `image-policy delete --name ours`.

## Who may write policies

`image_policy` has permissions of its own (`access/defs/policy/image_policy_manager.json`),
separate from those of `container`. Today both need the `admin` role, so a policy
protects against mistakes, not against an administrator. It limits a caller only if that caller
gets a role that may apply containers and not policies.

Deleting the last policy allows every image again. The answer to that delete says so in `note`.

## When a policy is not in force

- **An older control plane.** One that predates `image_policy` keeps the policies in its state file but
  does not check them: after a rollback every image is accepted. Once the newer version runs again
  they are in force again, and `container diff` names what was declared outside them meanwhile.
  A version from before 2026-12-16 does not keep them either: they are gone after its first save. So
  look at `image-policy list` after coming back.
- **A crash right after the apply.** `image-policy apply` succeeds before the policy is on disk. The
  control plane writes its state every 5 seconds and when it is stopped. If it dies in between, the
  policy is gone after the restart, like most declarations made in that time (and a deleted one is back).
  `image-policy list` shows what is in force.

## What it does not do

**It does not check who built an image.** A name says where the image comes from. If the
registry, or a mirror configured in the node's containerd, serves something else under an
allowed name, a rule without a digest lets it through. A rule with a digest does not: containerd checks
what it pulled against the digest.

Signatures would close that gap for tags. They have to be checked where the digest is known, on the
node. containerd (2.3.2 is what the e2e environment uses) can call a verifier on
each pull, `io.containerd.image-verifier.v1.bindir`, but:

- only when CRI pulls through the transfer service. That is the default, but containerd
  pulls in its older way, which calls no verifier, if `use_local_image_pull` is set, or (with
  a warning in its log) an option that the transfer service lacks;
- an empty or missing verifier directory allows everything;
- an image that the node has already is not pulled, so it is not checked.

So the node would have to report that its verifier is in force before a policy could rely on it.

## References

- distribution/reference, the parser that containerd uses too: https://github.com/distribution/reference
- containers-policy.json, whose scopes are also names written in full: https://github.com/containers/image/blob/main/docs/containers-policy.json.5.md
- containerd, image verification: https://github.com/containerd/containerd/blob/main/docs/image-verification.md
- Kubernetes ImagePolicyWebhook: https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#imagepolicywebhook
