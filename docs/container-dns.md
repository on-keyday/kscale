# DNS, hostname and /etc/hosts of a pod

A container with `network: pod` has its own `/etc/resolv.conf`, hostname and
`/etc/hosts`. A container on the host network uses the node's.

## DNS servers

```
container apply --name runner --node workload/n1 --image registry.example/runner:1 --network pod \
  --dns '["198.51.100.53"]' \
  --egress '["dns:198.51.100.53", "tcp:api.example.com:443"]'
```

`dns` is what the container asks: at most 3 IPv4 addresses, in that order. It opens
nothing. `egress` is what the container may reach, so the server is in both;
`container apply` refuses a server that `egress` does not open on UDP port 53. The
entry `dns:<address>` opens it, and lets `egress` name destinations by DNS name
([egress-by-name.md](egress-by-name.md)). `udp:<address or CIDR>:53` opens it
without that; `udp:0.0.0.0/0:53` does not reach a server on a private address.

- A DNS server that is the node itself (one of its own addresses) is never reachable
  from its pods. Apply cannot see that, and every lookup times out.
- A DNS server in another pod: declare `"dns": ["169.254.1.1"]` (the
  pods' gateway) here and `"peer_ports": ["udp:53:<this container>"]` there. No
  egress is needed, and apply does not check that the other side is there.
- Changing `dns` recreates the container. Changing `egress` does not. If you take the
  current server out of `egress` in the same apply, a container that waits for its
  new image, or that goes back to its last healthy declaration (`update_deadline`),
  asks a server it can no longer reach.
- There are no search domains or options: use full names.

Without `dns`:

| `egress` | `/etc/resolv.conf` |
|---|---|
| opens port 53 to something (an entry without a port does) | a copy of the node's, as before the field existed. The agent logs it. Declare `dns` instead: the copy differs between nodes and shows the node's servers and search domains |
| does not | empty; a lookup asks the pod's own loopback and fails |

An `egress` that opens port 53 later does not bring the node's servers into a running
container. Declare `dns` with it.

## Hostname

The hostname is the container's name. If the name is not a DNS label (lower-case
letters, digits and `-`, at most 63), other characters become `-`, the rest is cut
and a digest is added: `web.v1` has the hostname `web-v1-378af7f2`. A container
that runs on several nodes has the same hostname on each.

## /etc/hosts

The agent writes it: `localhost` and the container's hostname, with the pod IP. The
container may change it until it is recreated; nothing limits how large it makes the
file. With `readonly_rootfs` it cannot. A volume or a `secret_files` entry at
`/etc/hosts` takes its place.

The files are in `pod_hosts/` in the agent's data directory (`--data`), which only
the agent may open and the container runtime has to see at the same path. With
`user_namespace: pod` that directory's filesystem has to support ID-mapped mounts.

## Containers from before

An agent update recreates nothing. A pod that runs keeps the node's hostname and
files until its next recreate. If something depends on the node's name, on a line
of the node's `/etc/hosts` or on its search domains, change that first.
