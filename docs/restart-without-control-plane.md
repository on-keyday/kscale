# Restarting a node while the control plane is out of reach

An agent records what the control plane last applied to it. When it starts and no
connection to the control plane has stayed up within `--restore-after` (default
1m), it applies the record and serves again. The control plane's pushes replace the
restored values once it connects. An exception: a field of `popcache_config` or
`dns_config` that was emptied meanwhile is not pushed (empty means "leave as it
is"), so its restored value stays until the agent restarts. Nor is the deletion of a
`dns_config`: the restored zone stays, and stays in the record.

| agent | what comes back | record in `<data>/` |
|---|---|---|
| dpagent (l4lb) | everything the control plane pushed | `applied.l4lb.json` |
| netagent | the VIP on `lo` and the tunnels to the l4lb fronts | `applied.net.json` |
| popcacheagent | origin, ports, TLS paths, qlog, wasm budgets, edge sites, wasm modules, the QUIC-LB config | `applied.popcache.json` |
| dnsagent, `--backend builtin` | port, domain, mail, nameservers, VIP | `applied.dns.json` |
| workloadagent | containers and the pod network's datapath | `applied.workload.*` |

- Only a node that was started (`node start`) starts again. A stopped one stays stopped.
- A popcache node behind an l4lb needs both popcacheagent and netagent: a reboot
  removes the VIP and the tunnels as well.
- netagent records the fronts even if a tunnel to one cannot be made, and tries that one
  again every 10 seconds. A VIP that was taken off `lo` is put back as often. While the
  node cannot take a VIP's packets, `vip list` does not have it in `applied_on`, and there
  is the alert `vip_not_taken` for it (`alert list`; nodewatch tells once it has lasted 5
  minutes). A VIP that failed when it was pushed, an IPv6 one also if only its tunnels did,
  is not in the record until it is pushed again; until then the alert is `reconcile_error`.
- Certificates and wasm binaries are read from the file store as they are at the
  restore. If popcache's default certificate or a wasm module is missing, the node does not
  start; the restore is tried again every `--restore-after`.
- Not restored: the HTTP cache, the wasm modules' state, the addresses they asked to
  block (`block_source`), and dnsagent with the Cloudflare backend (Cloudflare keeps
  answering; starting would write a possibly outdated VIP to the zone).
- A record is refused when a connected control plane last confirmed it longer ago
  than `--restore-max-age` (default 7 days, 0 = no limit), when it is damaged or of another
  version, or when others can read it. The log says why.
- A restored `source_block` ends by the node's clock. If that is wrong at the restore, the
  l4lb computes the ends again within seconds of the clock being set.
- What the control plane changed or stopped while the node could not hear of it is
  in force again after a restart, until the node connects.
- The records are private to the agent's user (0600). l4lb's and popcache's hold the
  QUIC-LB secret, and workloadagent's the workload secrets, those of `secret_files`
  too: the files are in memory and gone after a reboot, and the containers get them
  again from the record.
- A container with an `identity_dir` does not come back after a reboot until the node
  connects: only the control plane can issue its certificate, and no record holds one
  ([container-identity.md](container-identity.md)).
- popcacheagent also keeps `quic.popcache.key` there, a random key of this node
  alone, whatever `--restore-after` is. With it a restarted node tells the clients of
  its old QUIC connections that they are gone. Do not copy it to another node. If it
  is deleted, the agent makes a new one, and after that restart those clients wait
  for their idle timeout instead.
- `--restore-after 0` turns this off and deletes the record. `--auto-start` turns it off too.
