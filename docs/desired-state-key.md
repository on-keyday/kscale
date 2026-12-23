# The key of the desired state

`desired.dat` in the control plane's (CP's) data directory holds what was declared,
write-only secrets such as router passwords included. It is encrypted with a key of its
own, not with the CA secret (`ca_secret.key`, `KSCALE_CA_SECRET`): replacing the CA does not
cost the desired state.

The CP takes the key from, in this order:

1. `KSCALE_DESIRED_SECRET`, 64 hex characters (`openssl rand -hex 32`);
2. `desired_secret.key` in the data directory, 32 raw bytes. The CP makes it when there is
   none, except in the two cases below.

It makes none, and does not start:

- when `desired.dat` is there and its key is not. Put the key back;
- when `KSCALE_CA_SECRET` is set. The CA secret is then kept off the data disk, and a key
  beside `desired.dat` would undo that for the desired state. Set `KSCALE_DESIRED_SECRET`,
  also before the first start of a CP that adds this key.

If the key is lost, `desired.dat` cannot be read, but the one in a backup can:
[take it from there](#take-the-desired-state-from-a-backup).

Do not move `desired.dat` away just to make the CP start. It then starts with nothing
declared, and the nodes remove what they run, containers included, as they connect.

## When the CP does not start

The start of `desired.dat` names its key by an id, which does not give the key away. So the
error in the log tells:

- **`encrypted with a key this control plane does not have`**: the file is not the problem.
  The message has the id of the key it needs, and the ids and places of the keys that are here.
- **`fails authentication`**: the file was changed or cut off.
  [Take it from a backup](#take-the-desired-state-from-a-backup). But if the message says
  that the file has no header, it is from before the desired state had its own key, and the
  CA secret may have been replaced since. Then first copy the earlier `ca_secret.key` to
  `desired_secret.key.old`, start the CP, and delete the copy when the CP has logged
  `the desired state is encrypted with the current key`.
- **`unknown version of the desired state file`**: a newer CP wrote it. Run that one.

The CP leaves the file as it is in all three cases.

## Take the desired state from a backup

For when `desired.dat` is damaged or its key is lost, and the rest of the data directory is
fine. Do not `controlplane restore` for this: that also puts back the certificates.

In a [backup](cp-backup.md), `desired.dat` is under the CA secret, which every CP reads.

1. Where the backup's identity is, unpack it into an empty directory:

       age -d -i backup-identity.txt -o cp.tar cp.age && tar -xf cp.tar desired.dat ca_secret.key

2. Copy `desired.dat` to the CP's host. With the CP stopped, move the one in the data
   directory aside, and put the copy in its place, owned by the user the CP runs as.
3. If the CA was replaced after the backup was taken, also put the unpacked `ca_secret.key`
   in the data directory as `desired_secret.key.old`, and delete that when the CP has logged
   `the desired state is encrypted with the current key`.
4. Start the CP. If the key was lost it makes a new one, or takes the one you set in
   `KSCALE_DESIRED_SECRET`. Changes since the backup are undone.
5. Delete `cp.tar` and the unpacked files: the CA secret is among them in the clear.

## Replace the key

Not while a release of the CP can still be rolled back together with its `desired.dat`: that
copy is under the old key.

With the CP stopped, in the data directory. If `desired_secret.key.old` is there already, an
earlier replacement may not be finished, and that file may be the only key that opens
`desired.dat`: do not overwrite it. Do steps 2 and 3 for it, then begin at step 1.

1. `mv desired_secret.key desired_secret.key.old`. If `KSCALE_CA_SECRET` is set, also write 32
   new random bytes to `desired_secret.key`: the CP does not make it then.

   If the key is in `KSCALE_DESIRED_SECRET` instead, write its value to the file:
   `xxd -r -p > desired_secret.key.old`, paste the 64 characters, Enter, Ctrl-D. Check
   that the file has exactly 32 bytes (`wc -c`). Only then set the variable to a new key.

   Either way the files must have mode 0600 and belong to the user the CP runs as.
2. Start the CP. It reads the file with the old key, and within seconds writes it with the
   new one.
3. When it has logged `the desired state is encrypted with the current key`, delete
   `desired_secret.key.old`.

The same way, a CP moves from `desired_secret.key` to `KSCALE_DESIRED_SECRET`: set the
variable, start, wait for the log line, delete the file.

Copies of `desired.dat` made before stay under the old key. Keep that key, away from the CP,
for as long as you may need them. If it got out, replace the secrets in the desired state as
well.

## Upgrade, and going back

A CP from before this key encrypted `desired.dat` with the CA secret. The first start of a
newer one reads that and writes it with the new key within seconds. The older CP cannot read
the result: it stops with `cipher: message authentication failed` and leaves the file as it
is. To go back to it, one of:

- Put back the `desired.dat` copied before the upgrade. Changes since then are lost.
- Keep the changes: take a [backup](cp-backup.md) from the newer CP, stop that, and
  [take `desired.dat` from the backup](#take-the-desired-state-from-a-backup). Then start the
  older CP.

Copies of the data directory made by hand need `desired_secret.key` too from the first start
of the newer CP on; `ca_secret.key` alone no longer opens `desired.dat`.

After going back, `desired_secret.key` can stay: the older CP ignores it, and the next upgrade uses it.
