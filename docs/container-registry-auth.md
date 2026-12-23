# Images from a registry that wants a login

A node pulls an image with a login if the container names one:

```
workload-secret apply --name regcred --value "$(cat config.json)"
container apply --name app --node workload/n1 --image registry.example/team/app:1 \
  --image_pull_secret regcred
```

The secret's value is a docker `config.json`:

```
{"auths": {"registry.example": {"auth": "<base64 of user:password>"}}}
```

`docker login` writes this file, unless a credential helper is configured: then the
entry is empty, and the agent refuses it. Use a robot account or a token that can only pull. The
value of a Kubernetes `kubernetes.io/dockerconfigjson` secret fits as it is.

- The node takes the entry of the image's registry and sends it to that host only (and
  to the token server that the registry names), not to a mirror configured in
  containerd. An image without a registry is from Docker Hub, whose entry is
  `https://index.docker.io/v1/` or `docker.io`.
- One entry is for a whole registry: a key with a repository path is ignored.
- `auth`, `username` with `password`, and `identitytoken` work. `registrytoken` does
  not (containerd ignores it).
- One secret may hold the logins of several registries.

## When it is used

Only for a pull, and a node pulls only an image it does not have.

- Changing the secret's value, or naming another secret, restarts nothing. The next pull
  uses it. A pull that failed with the old value is tried again at once.
- If the secret does not exist, or has no login for the registry, nothing is pulled:
  `container diff` says `Container/SecretMissing` or `Container/PullSecretInvalid`. A running
  container stays. If the node has the image, the secret is not looked at, so a mistake in
  it shows only on a node that has to pull.
- If the registry refuses the login, `container diff` shows the failed pull, with the
  login taken out of the message (values of at least 4 characters).
- An update that goes back (`update_deadline`) pulls the earlier image with the current
  secret if both images are from one repository, else, or if there is no current secret,
  with the secret that image had.

## Who gets to see it

The value goes where those of `secret_env` go: only to the nodes of containers that
name it, and into the agent's records on those nodes
([restart-without-control-plane.md](restart-without-control-plane.md)). It is not in the
container. `workload-secret get`, `container get` and `diff` show the name.

An image that was pulled with a login is then on the node for every container
there that names it, also without the secret. kscale does not prevent that: whoever may
declare such a container may also name the secret.

An agent that predates the field does not get the container; `container apply` says so.
Adding the field to a container that runs on such a node therefore stops it there: update
the node's agent first.
