# Bootstrap tokens

A bootstrap token enrolls one node or person: it is exchanged for a certificate, once. An
`admin` issues it for an app and a name suffix, puts it in the enrolling client's
`<data>/bootstrap.<role>.token` (decoded from base64), and the client enrolls with it.

    cli --resource bootstrap-token --op issue --appName net --domain net.dp.system.<domain> \
        --duration 5m --expires_period 168h

The response has the token (a secret, shown only here), the root CA's pin, and the token's
**id**. The id is public: it is the start of the token's SHA-256, so
`sha256sum bootstrap.net.token | cut -c1-16` tells which token a file holds. The control
plane's log names tokens by it, and the control plane keeps the hash, not the token.

    cli --resource bootstrap-token --op list
    cli --resource bootstrap-token --op get --id <id>
    cli --resource bootstrap-token --op revoke --id <id>

| state | meaning |
|---|---|
| `unused` | it can enroll one name that ends in `common_name_suffix` |
| `unconfirmed` | it enrolled `used_by`, and that certificate has not been presented yet |
| `used` | the certificate was presented (`confirmed_at`) |
| `revoked` | it was revoked; with `used_by`, after it had enrolled that name |
| `expired` | it expired without being used |

Tokens survive a restart of the control plane. A token is listed until 7 days after it
expired. `failed_attempts` and `last_failure` count from the control plane's last start.

## When a token is spent

A refused enrollment does not spend it: correct the name or the app, and try again with the
same token until it expires.

An enrollment that succeeds binds the token to that name. The client may still not have
received its certificate, or not have saved it, so in the state `unconfirmed` the same token
enrolls the same name again, at most 5 times in all, and each new certificate replaces
the one before. The first connection with the certificate ends that. A client connects only
after it has saved the certificate, and asks for none when its data directory cannot be
written. Clients that share a data directory enroll one at a time and use the same
certificate; two data directories with the same token and name replace each other's.

A name that stays `unconfirmed` probably never came back with its certificate. Once the token
has expired, make sure that the node is not connected (`node --op list`): a confirmation that
could not be written may be lost at the next restart of the control plane. Then delete the
certificate (`certificate --op delete`) and issue a new token.

## If a token got out

Revoke it. If the response has `used_by`, somebody enrolled that name with it, and
revoking the token does not touch the certificate: delete that too. A `used` token cannot
be revoked; the error says which name it enrolled.

When the control plane cannot write the revocation to its disk, the revoke reports an error, and
the token is refused all the same. The error says which of these holds:

- `revoked for good`: also after a restart. If its record could not be written, it was deleted
  instead, which works on a full disk too. Until the control plane has written it again, a
  restart takes the token off the list.
- `perhaps only until the control plane restarts`: the record could not be deleted either, and
  the token may be usable again after a restart. Make the disk writable before you restart.

The control plane tries again every minute; revoking the token again tries at once. A token whose
use could not be written is handled in the same way, except that it cannot be revoked: look for
`bootstrap token` errors in the control plane's log.

The response repeats the id. A control plane from before the ids ignores `--id` and answers
without one: it has revoked nothing.

A client refused because its certificate was "revoked or replaced" right after it enrolled
may mean that somebody else used its token in between. `certificates` is then more than 1,
`used_from` is the address of the last enrollment, and the control plane's log has both
addresses ("enrolled its name again").
