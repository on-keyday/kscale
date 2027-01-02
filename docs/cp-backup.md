# Control plane backup and restore

The control plane (CP) keeps its state in one directory (`--data`). Some of it exists
nowhere else: the root CA key, and write-only secrets such as router passwords. A
backup is one encrypted file with that state, taken from the running CP.

## Set it up

1. On a machine that is not the CP's host, make an [age](https://age-encryption.org/)
   key pair: `age-keygen -o backup-identity.txt`. The file is the identity (private
   key). Keep it offline, not on the CP's host and not beside the backups. Without it no
   backup can be read.
2. Put the public key it prints (`age1...`) in a file on the CP's host, one recipient
   per line. Two recipients with separately kept identities survive the loss of one.
3. Start the CP with `--backup-recipients <that file>`. Without the flag the CP refuses
   to make a backup. The file is read at start only.

## Take a backup

    cli --addr <cp> --data <dir> --backup cp-2026-01-02.age

It needs the `admin` role. The CLI prints the file's sha256 and size, does not
overwrite a file, and leaves none under that name when the transfer fails.

Record the flags the CP is started with along with the backup. They are not in it:
`--ca-domain` above all, which must match every client and node, then
`--expired-renew-window`, `--source-block-protect`, the ports, the certificate lifetimes,
the cplane file limits, and the `--backup-recipients` file.

The caller receives ciphertext only and cannot choose the recipient. That protects the
file wherever it is kept. The predefined policies allow nobody to run commands on the CP
or on a node (`remote_shell`). A policy that allows `cplane_execute_command` hands the CA
key to whoever it allows.

The CP takes the state at one point in time. Certificate operations and cplane file
changes wait while it reads the CA's files and the desired state into memory, not while
it sends the backup.

A version of a cplane file that is lost on the CP's disk (gone, changed, or an I/O error)
is left out, so that it does not prevent the rest from being backed up. The exit code
tells:

- **0**: every cplane file is in the file. A certificate record that is gone from the CP's
  disk is not noticed here, only by the check below, so run that on every backup you keep.
- **3**: the file was saved and restores, but lost versions are not in it. The CLI prints
  how many; the CP's log has their digests. Taking the backup again does not help. Upload
  the file again if the check below names it. A lost previous version goes away when newer
  uploads push it out of the history.
- **1**: it failed, and no backup was saved unless the message says that the file is
  complete. A cplane file the CP cannot read for another reason, such as its permissions
  or too many open files, ends here. Fix that, then take the backup again.

## Check a backup

    controlplane restore --check --archive cp-2026-01-02.age --identity backup-identity.txt

This unpacks the backup into a temporary directory, opens the CA, every desired state
store and the cplane files with the code the CP starts with, compares them with what
the CP recorded, and removes the directory. It exits non-zero when anything is damaged,
missing or different. It does not contact a CP or a node. Check every backup: a success
of `cli --backup` does not say that the CA's records and the desired state read back.

- Run it where the identity is. While it runs, the restored files are under `$TMPDIR`.
  The CA and the desired state are encrypted there and their key is not written, but
  the cplane files are in the clear. They are removed also when the check is interrupted
  or its terminal goes away. After a SIGKILL or a power loss, remove
  `$TMPDIR/kscale-restore-check-*` yourself.
- `--identity -` reads the identity from stdin.
- Compare the printed `ca_pin` with the CP's `public_key_pin`
  (`cli --resource certificate --op ca`), noted down beforehand. Whoever knows the
  recipient can make a file that passes every other check.
- Use a `controlplane` binary of the build that took the backup (the check prints it).
  Another build may report `NOTE: this build writes the desired state of ...
  differently`, which does not say whether something was lost.

## Restore

1. Make sure the old CP does not run and cannot come back. Two CPs with one CA would
   issue certificates that the other does not know.
2. Restore into a new or empty directory:

       controlplane restore --archive cp-2026-01-02.age --identity backup-identity.txt --data <dir>

   An empty directory is replaced at the end, so it cannot be a mount point, and its
   owner and mode are not kept. A restore that fails leaves it as it was. When the backup
   unpacks but the CA or the desired state does not open, the unpacked files stay beside
   `<dir>` for a closer look, cplane files in the clear: the message says where. Remove
   them afterwards. Damaged certificate
   records and cplane files do not stop the restore. It prints a WARNING for each:
   enroll those nodes, or upload those files, again.

   If the CP gets its CA secret from `KSCALE_CA_SECRET`, set it for this command too:
   it is compared with the backup's, and not written to disk. Otherwise the secret is
   written to `<dir>/ca_secret.key`.

   The [key of the desired state](desired-state-key.md) is not in the backup and not needed.
   The CP that starts from `<dir>` makes a new one, or takes it from `KSCALE_DESIRED_SECRET`,
   which must be set if `KSCALE_CA_SECRET` is.
3. Give `<dir>` to the user the CP runs as, and start the CP with `--data <dir>` and the
   other flags the old CP had. They are not in the backup (see
   [Take a backup](#take-a-backup)). With another `--ca-domain`, the nodes' and admins'
   certificates do not fit the CP.

What happened after the backup is lost:

- **Revoked certificates are valid again** until they expire. Revoke them again. For a
  node retired since the backup, that is `expected-node --op delete`, then
  `--op retire` ([node-retire.md](node-retire.md)): its declaration is back too.
- **Nodes that enrolled or renewed since then are refused**, because the restored CA does
  not know their certificate. Enroll them again with a new token. Every renewal counts,
  and a node renews after a third of its certificate's validity (`--machine-cert-exp`, 7
  days by default: about every 56 hours). A backup older than that means enrolling every
  node again.
- **Changes to the desired state are undone**, and the CP pushes the older state to the
  nodes as they connect. Apply what changed since then again.
- **Deleted role bindings are back**, unless they have expired. Look at `cli --resource
  role-binding --op list` ([role-binding.md](role-binding.md)).
- **Bootstrap tokens** that were still usable are revoked by the restore: the backup does
  not know which of them were used since. Issue new ones ([bootstrap-token.md](bootstrap-token.md)).

Certificate serials and object revisions do not go back. A restore moves the next
serial to at least the current time in microseconds, and the stores issue revisions
from the clock in the same way. This relies on the clock: set it before restoring.
A serial issued twice anyway, for example after copying the files back by hand, does not
let the earlier certificate in: the CA compares the whole certificate, not only the serial.
(A CP built before this check compared the serial only. What it stored about a renewal the
node had not completed is still compared that way, until the node presents its new
certificate or the old one expires.)

## What is in the file

An age file that holds a tar. `age -d -i backup-identity.txt cp.age | tar -t` lists it
without kscale. `manifest.json` comes first: format version, creation time, the CP's
build, the CA's pin, record counts, and the size and sha256 of every file. The rest are
the files of the data directory, `ca_secret.key` included even when the CP has it from
the environment, because the CA and the desired state cannot be read without it:
`desired.dat` is encrypted with it here, unlike in the data directory
([desired-state-key.md](desired-state-key.md)).

`controlplane restore` tells these apart: no given identity fits, the file is damaged
or cut off, or its format version is unknown.

Not implemented: taking backups on a schedule, copying them to other hosts, and
removing old ones.
