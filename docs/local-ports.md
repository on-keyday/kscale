# A container's port on the node's loopback

`local_ports` publishes a TCP port of a pod-network container on the node's 127.0.0.1
and nowhere else. The workload agent listens there and relays each connection to the pod.

| entry | who may connect |
|---|---|
| `tcp:<host port>:<container port>` | every process in the node's network namespace |
| `tcp:<host port>:<container port>:uid=<uid>[:uid=<uid>]...` | only those of the node's users, at most 64 |

```
container apply --name llm --node workload/n1 --image registry.example/llm:1 --network pod \
  --local_ports tcp:8090:8080:uid=1000:uid=1001
```

Name the callers if not everybody on the node may use the service. Loopback keeps other
machines out, but not the node's other users or its host-network containers, and the
container cannot tell them apart: every connection comes from the node.

A change takes effect without recreating the container. When the uids change, the open
connections of users that are not among the new ones are closed. If the entry had no uids
before, that is all of its connections, because nobody looked up whose they were.

## Who the caller is

The uid is that of the user who created the calling socket, as the node numbers it. The
agent asks the kernel for it when it accepts the connection, before it connects to the pod.

- Root is a user like the others: without `uid=0` root's connections are refused. That
  does not protect the service from root, who can become any user.
- `uid=0` lets in every host-network container that runs as root, which is the default.
  Give such a container a [`run_as`](container-user.md) and name that uid. With
  `user_namespace: pod` its uid on the node is another one than in the container.
- A program that connects for others (a proxy, `ssh -L`) counts as its own user.
- A caller that has closed its socket by the time the agent looks has no uid, and is
  refused. One that has only finished writing is known.

## The pod's own address

To relay, the node has a route to the pod, which all its processes can use. Without uids they
reach the declared container port at the pod's address, too. As soon as one entry of the
container has uids, the agent puts a small eBPF program (`kscale_lgate`) on the node's end of
the pod's veth: of the programs that use ordinary sockets, only those of the agent's own user
can have TCP connections to the pod's address, whatever the port. Everybody else, the named
users included, has to use 127.0.0.1; a connection to the pod's address gets no answer.

The program is there for as long as the datapath lets the pod answer the node. With
`--netdp-pin-dir` both stay while the agent is stopped, and the next agent takes them over.

- When the first uid is declared, the connections that others have to the pod's address
  stop working: they time out. Without `--netdp-pin-dir`, what such a connection still has
  to send can reach the pod if the agent stops meanwhile; an answer cannot come back.
- Whoever runs as the agent's user gets past it, so run nothing else as that user. An agent
  that runs as root lets every root process of the node through.
- A process with `CAP_NET_RAW` in the node's network can get past it with hand-made
  packets, and containers on the host network have that capability by default. The program
  stops ordinary programs of other users, not one that is built to break in.
- If the program cannot be attached, the container's local ports are not published, the
  datapath drops the pod's answers to the node, and `container diff` says why.

## Refused connections

A caller on 127.0.0.1 sees its connection opened and then closed or reset, without an answer.

- The agent's log has `localport: connection refused` with the uid, or with the error if
  it could not tell the uid. It has at most one such line per port in 10 seconds;
  `not_logged` counts the ones left out before it.
- The metric `ksdk_workload_local_port_refused_total` counts them by `reason`:
  `not_allowed`, `unidentified` or `too_many`.

`too_many`: at most 1024 connections are open per host port, with or without uids, and in
all ports together as many as fit in half of the agent's file descriptors (6 for each). A
caller that opens and keeps that many keeps the others out, so name the callers if you do not
trust everybody on the node. Quiet connections are not closed to make room.

## Agents that do not know `uid=`

Update the workload agents before you declare it. An older agent refuses the whole
declaration (`container diff` says so): the port is not open to everybody, but until the
update the container gets none of its `ports`, `peer_ports` and `egress` either.
If an older agent replaces one that knows it, with `--netdp-pin-dir`, the program on the
pod's address stays until the pod is recreated.
An older control plane refuses to apply such an entry, but passes on one it has stored.
