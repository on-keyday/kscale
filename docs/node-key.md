# Where the private key of a node lives

A client of the control plane (an agent, the cli) has a certificate and its private key in
one file, `<data>/client.<role>.boot`. The certificate says who it is, and the key proves it:
whoever has the key can connect as that client, and can renew the certificate for as long as
the control plane lets them.

There are two places for the key (`ca.KeyStore`):

| | key | what the file holds |
|---|---|---|
| the file (default) | Ed25519 | the key itself, unencrypted, mode 0600 |
| the TPM (`ca/tpmkey`) | ECDSA P-256 | the key wrapped by the TPM; useless on another machine |

**No binary has a flag for the TPM yet.** The code that enrolls has to pass a store
(`client.EnrollWithKeys`); every binary still uses the file.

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
makes the new key in the TPM. Until then the old key is in the file. Copies made of the file
before stop working when the renewed certificate is first presented, as after any renewal.

**From the TPM to the file:** refused (`the saved private key is held by a TPM`), so that a
forgotten option does not take the key out of the TPM's protection. Set the file aside and
enroll again.

## When the key does not load

A saved key is used once when it is loaded, so these show at start and not in a handshake:

| error | cause | what to do |
|---|---|---|
| `open the TPM: ...` | no TPM, or no permission | fix the access; the file is still good |
| `this TPM did not make the saved key, or was cleared since` | the file came from another machine; the TPM was cleared; the TPM or the mainboard was replaced; the file is damaged | set the file aside and enroll again with a new bootstrap token |
| `the TPM's owner hierarchy has a password` | somebody took ownership of the TPM | remove the password (a TPM clear does, and loses the key) |

Nothing is replaced on its own in these cases, not even when a bootstrap token is there: the
file is still good if the TPM comes back. A process that was running with an older certificate
does not renew over such a file either. To enroll the same name again, its old certificate
has to be revoked or expired.

## Format

The wrapped key is the ASN.1 `TSS2 PRIVATE KEY`
([draft-bottomley-tpm2-keys](https://www.hansenpartnership.com/draft-bottomley-tpm2-keys.txt)),
in the place where the PKCS#8 key otherwise is. Nothing is stored in the TPM, so no handle
has to be reserved for kscale. A binary from before this change does not load such a file.

## Testing

`go test -v ./ca/tpmkey/` runs against an emulated TPM, `swtpm`. Without it in `PATH` the tests
skip themselves and the package still reports `ok`: look for `SKIP` after a change here.
