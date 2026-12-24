# What the CA did, in metrics

The control plane counts how each operation of its CA ended. The counts are in its metrics,
which `metricsgw` serves with those of the nodes ([metrics-gateway.md](metrics-gateway.md)).
They start at 0 when the control plane starts. Every series exists from then on.

| metric | |
|---|---|
| `kscale_ca_operations_total{operation,result}` | operations that ended with the result |
| `kscale_ca_sessions_closed_total{reason}` | admitted connections closed because their certificate was `revoked`, had `expired`, or was `replaced` while the connection was being made (the name was enrolled again, or presented its renewed certificate) |

| `operation` | |
|---|---|
| `connect` | a handshake with a certificate; also a request that cannot be read |
| `bootstrap` | an enrollment with a bootstrap token |
| `renew` | a node renews its certificate |
| `renew_expired` | the same, with a certificate that has already expired |
| `issue` | a certificate the control plane issues without a handshake (container identities); not the control plane's own |
| `revoke` | the removal of a name's certificate |

| `result` | |
|---|---|
| `ok` | done. For a renewal: the new certificate was sent. That the node saved it shows only when it connects with it |
| `incomplete` | the peer went away or was silent. A certificate may have been issued already and not have reached it |
| `internal` | the control plane failed, or could not save the change; see its log |
| `on_migration` | the CA storage was being replaced |
| `ca_expired` | the root CA certificate has expired |
| `bad_request` | malformed, or a signature that does not verify |
| `token_invalid` | the bootstrap token is unknown, used, revoked or expired |
| `name_not_allowed`, `name_in_use` | the common name of an enrollment |
| `usage_mismatch` | the token or certificate is for another app |
| `cert_untrusted` | not issued by this CA |
| `cert_revoked` | the name has no certificate any more |
| `cert_replaced` | the name has another certificate |
| `cert_expired` | expired, but it can still be renewed |
| `renew_window_passed` | expired for too long to be renewed |
| `renewal_not_allowed` | the control plane replaces certificates of this kind itself |
| `not_found` | `revoke` only: the name has no certificate |

The metrics do not say which node or address it was. The control plane's log does.

## Alerts

No alert comes with these metrics. For Prometheus, with a threshold that fits the installation:

    # refused handshakes
    sum by (operation, result) (increase(kscale_ca_operations_total{operation!~"issue|revoke",result!~"ok|incomplete|internal|on_migration"}[10m])) > 20

    # the control plane fails to answer them
    sum by (operation) (increase(kscale_ca_operations_total{result="internal"}[10m])) > 0

    # the CA renews nobody
    sum(increase(kscale_ca_operations_total{operation=~"renew|renew_expired",result="ok"}[2h])) == 0

Nodes, `metricsgw` and `nodewatch` renew every 30 minutes by default; the range of the last
one has to be longer than that. It says nothing about a single node: while anything else
still renews, `metricsgw` itself for one, the sum is not 0. For a node there are the control
plane's own alerts `cert_expiring` and `cert_not_adopted`.
