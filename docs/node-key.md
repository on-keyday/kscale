# Where the private key of a node lives

A client of the control plane (an agent, the cli) has a certificate and its private key in
one file, `<data>/client.<role>.boot`. The certificate says who it is, and the key proves it:
whoever has the key can connect as that client, and can renew the certificate for as long as
the control plane lets them.

Every binary that enrolls (the dataplane agents, metricsgw, nodewatch, cli, katui,
remoteshell) takes `--key-store` for the place of the key:

| `--key-store` | key | what the file holds |
|---|---|---|
| `file` (default) | Ed25519 | the key itself, unencrypted, mode 0600 |
| `tpm` | ECDSA P-256 | the key wrapped by the TPM; useless on another machine |

Commands that share a data directory and a role (cli, katui, remoteshell) share the file, so
give all of them the same `--key-store`.

## What the TPM protects against, and what not

It stops a copy: a backup, a disk image or a file read from the node does not contain the
identity, because the TPM never gives the key out.

It does not stop somebody who controls the node while they control it. The key has no
password, so a process that may open `/dev/tpmrm0` and read the file can sign with it there.

The control plane does not check where a key lives. A P-256 certificate is not proof of a
TPM: somebody with a bootstrap token can enroll a software key of either kind. (Proof would
take attestation, as in SPIRE's `tpm_devid`.)

## Requirements

- A TPM 2.0 with P-256, whose owner hierarchy has no password.
- Read and write access to `/dev/tpmrm0` for the user that the client runs as.
- **A control plane that knows P-256 keys. Upgrade it before the first client uses one.** An
  older one refuses the enrollment or renewal, which costs neither the token nor the current
  certificate; there is no fallback to a key in the file. An older one also refuses to
  *connect* a client that already has a P-256 certificate. So after a rollback of the control
  plane such clients are out until it is upgraded again.

## Changing the place

**From the file to the TPM:** the saved certificate goes on working, and the next renewal
makes the new key in the TPM: within 30 minutes for an agent, nodewatch and metricsgw
(`--renew-interval`), and after a third of the certificate's lifetime for the others. Until
then the old key is in the file, and the client logs that once when it starts. If the log says that the key store cannot
make a key, fix that before the certificate expires: it is not renewed until then. Copies made
of the file before stop working when the renewed certificate is first presented, as after any
renewal.

**From the TPM to the file:** refused (`the saved private key is in a key store that is not
selected`), so that a forgotten option does not take the key out of the TPM's protection.
[Enroll again](#enrolling-again) without the option.

## When the key does not load

A saved key is used once when it is loaded, so these show at start and not in a handshake. An
agent logs them as `dataplane: enroll`, keeps running, and tries again every few seconds. What
does not need the control plane goes on, such as serving from its last config
([restart-without-control-plane.md](restart-without-control-plane.md)).

| error | cause | what to do |
|---|---|---|
| `open the TPM: ...` | no TPM, or no permission | fix the access; the file is still good |
| `this TPM did not make the saved key, or was cleared since` | the file came from another machine; the TPM was cleared; the TPM or the mainboard was replaced; the file is damaged | [enroll again](#enrolling-again) |
| `the TPM's owner hierarchy has a password` | somebody took ownership of the TPM | remove the password (a TPM clear does, and loses the key) |

Nothing is replaced on its own in these cases, not even when a bootstrap token is there: the
file is still good if the TPM comes back. A process that was running with an older certificate
does not renew over such a file either.

A file that holds neither a key nor a reference to one is damaged for every place
(`failed to parse private key`). A process that still runs with a good certificate replaces it
at its next renewal; otherwise enroll again.

### Enrolling again

After the TPM or the machine was replaced, or the TPM cleared, for a node `<cn>`:

1. Revoke the old certificate. The control plane refuses a name that has an unexpired one
   (`already holds an unexpired certificate`):

       cli --resource certificate --op delete --common_name <cn>

   On a workload node the certificates of its containers are revoked with it
   ([container-identity.md](container-identity.md)).
2. Issue a bootstrap token ([bootstrap-token.md](bootstrap-token.md)) and write it to
   `<data>/bootstrap.<role>.token` on the node, with the CA pin beside it if the node runs with
   `--require-ca-pin`.
3. Move `<data>/client.<role>.boot` away. A running dataplane agent
   enrolls at its next attempt; restart metricsgw and nodewatch.

The order matters little: a refused enrollment does not spend the token, and the agent tries
again. If the control plane restarted between 1 and 3, create the name's authority again
([node-retire.md](node-retire.md), "Bringing it back"). The node's declarations stay as they
are.

**The admin's own key.** Step 1 takes an admin. If the only admin certificate had its key in the
TPM that is gone, nobody can revoke it: wait until it expires. The control plane then writes
a new `bootstrap.admin.token` in its data directory, once no other bootstrap token is
outstanding (a restart of the control plane does not wait for those). Losing the file has the same effect with
`--key-store=file`, but there a backup of the file helps, and with a TPM it does not.

## Format

The wrapped key is the ASN.1 `TSS2 PRIVATE KEY`
([draft-bottomley-tpm2-keys](https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.txt)),
in the place where the PKCS#8 key otherwise is. Nothing is stored in the TPM, so no handle
has to be reserved for kscale. A binary from before this change does not load such a file.

## Testing

`go test -v ./ca/tpmkey/` runs against an emulated TPM, `swtpm`. Without it in `PATH` the tests
skip themselves and the package still reports `ok`: look for `SKIP` after a change here.
