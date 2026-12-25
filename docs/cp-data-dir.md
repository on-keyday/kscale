# The control plane's data directory on another volume

The control plane (CP) makes a new root CA in a data directory (`--data`) that has none.
That is right for the first start only. Later it cuts off every node: their certificates are
from the old CA, and each has to [enroll again](bootstrap-token.md). So the CP makes a new CA
only when `ca_state.dat` is not there and `storage/` has no records of a CA that was in use.
`desired.dat` does not count: the [desired state](desired-state-key.md) outlives a CA.

## Name the CA, so that a missing volume stops the CP

A mount point whose volume is not mounted is an empty directory. The CP cannot tell it from a
first start. After the first start, give it the CA's pin:

    cli --addr <cp> --data <dir> --resource certificate --op ca     # public_key_pin
    controlplane --data <dir> --ca-pin sha256:<hex> ...

With `--ca-pin` the CP does not start on a directory that has no CA, or another one, and makes
none. The CP also logs the pin (`ca_pin`) at every start. A restored
[backup](cp-backup.md) has the same pin. If you replace the CA on purpose, start once without
the flag, then set the new pin.

A CP that makes a CA logs the warning `made a new root CA`. If it had one before, stop it, mount
the volume and start it again: the old CA is still on the volume, and nodes that are enrolled
kept their certificates.

Under systemd, also add these to the `[Unit]` section of the CP's unit. They protect the first
start too:

    RequiresMountsFor=<dir>
    AssertPathIsMountPoint=<mount point>

The first starts the CP after the mount. It does nothing when systemd knows of no mount for the
directory, for example because the line in `/etc/fstab` is gone; then the second keeps the CP
from starting.

## Links

`ca_state.dat`, `desired.dat`, the key files (`ca_secret.key`, `desired_secret.key`) and a
client's cached certificate (`client.<role>.boot`) may be links to files on another volume.
`bootstrap.<role>.ca-pin` may be one where a client only reads it; the CP replaces its own.

- A save replaces the file the link leads to, and keeps the link. It writes a temporary file
  beside that file first, so the user the CP runs as must be able to write to that directory.
- A link that leads nowhere is an error. The CP does not start, and a client does not use its
  bootstrap token. Mount the volume, or remove the link if you want a new file.

Before this, a save replaced the link with a plain file, and the volume kept the old content.
If you had such links, check whether they still are, before you rely on the volume's copy.
A client whose certificate is a link into a directory it cannot write to did renew before,
beside the link. Now it logs `cert renewal failed` and stops working when the certificate
expires: give it a directory it can write to.
The CP needs the same for `ca_state.dat` and `desired.dat`. Where it cannot write beside them:

- `ca_state.dat`: the CP does not start, because it cannot issue the certificate it identifies
  itself with (`failed to save CA state to file`, or `failed to save the caught-up CA state`).
  A full disk does the same. The CA and the nodes' certificates stay as they are: make the
  directory writable, or make room, and start the CP again.
- `storage/`: nothing new is issued. A certificate or a token can still be revoked on a full
  disk: `index.dat.new`, as large as `index.dat`, holds the space for that. Do not delete it to
  make room, and do not use it as `index.dat`: it is an older one, or incomplete. Without it (the
  disk was full before the CP could make it), and on btrfs and ZFS, a write that fails part way
  can damage `index.dat`. The CP then logs `a write to the CA storage's index failed part way`
  every minute until it has written the file again. Make room before you restart it: it may not
  start from the damaged file.
- `desired.dat`: the CP logs `desired state save failed`, and a restart loses the changes made
  since the last save that worked.

## `ca_state.dat is not there, but ... has the records of a CA that was in use`

`storage/` has the CA's key and the issued certificates, `ca_state.dat` says which of them is
the CA. The CP does not start with only the first.

- Put `ca_state.dat` back. One from a backup of this CA works also when it is older than
  `storage/`: the CP brings it up to date. (Only the serials of the CP's own short-lived
  certificates may be used a second time.) With the CP stopped, where the backup's identity
  is:

      age -d -i backup-identity.txt -o cp.tar cp.age && tar -xf cp.tar ca_state.dat

  Copy it to the data directory, owned by the user the CP runs as with mode 0600, and delete
  `cp.tar`, which has the CA secret in the clear. Leave `storage/` as it is: an older one would
  bring back revoked certificates, and the CP refuses it beside a newer state.
- Without any copy of it, the CA has to be made again: move `storage/` away, start the CP
  (without `--ca-pin`), and enroll every node again. The
  [desired state](desired-state-key.md) stays.
