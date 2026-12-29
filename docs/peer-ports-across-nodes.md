# peer_ports across nodes

A container's `peer_ports` entry `proto:port:<container>` lets the named
container reach that port at the pods' gateway address. When the two containers
run on different workload nodes, the packets travel between the nodes in IPIP
(`workload/netdp`), and each node must know the container on the other side.
The control plane tells it (`reconcile.PeerEndpoints`).

## What it takes

Both containers must meet all of these. Otherwise the connection is left out on
both nodes, and the control plane logs the reason
(`reconcile peer_endpoint: peer_ports across nodes left out`).

- `network: pod`, and a `node` selector that picks exactly one connected
  workload node. A container that runs on several nodes (`workload/*`) has no
  single address; its `peer_ports` work inside each node only.
- Its node has a `pod_subnet`, and its pod IP lies inside it. Pod IPs are
  unique only among nodes that declare one. A pod created before the
  declaration keeps its old address: recreate the container.
- Its node reports an address (the `interface` resource is applied and the
  node sends stats) and runs an agent with `ListPodEndpoints` and
  `SetRemoteEndpoints`.
- Its pod exists on the node.
- If the entry names a group (`proto:port:group:<name>`, [peer-groups.md](peer-groups.md)),
  the caller's node runs an agent that knows groups.

## How it works

1. Each agent reports the pods its own datapath has in place
   (`WorkloadService.ListPodEndpoints`). The control plane asks only the nodes
   that have a container in a connection across nodes, every 3 seconds and on
   every declaration change and node connect.
2. The control plane sends each node the full set of containers on the other
   side (`WorkloadService.SetRemoteEndpoints`): name, node address, pod IP, and
   those `peer_ports` entries that name a container of the receiving node, or a
   group with one in it (with its members on that node only). A node learns
   nothing about containers it has no connection with. A node is pushed only when
   its set changed, and once after it connected.
3. The agent hands the set to the datapath (`netdp.Datapath.SetRemoteEndpoints`).

## What to expect

- **A recreated pod has a new address.** Until the next pass (about 3 seconds;
  longer while a node does not answer, since the pass asks the nodes one after
  another with a 5 second limit each) the other node has the old one, and the
  connection is closed for that long.
  Nothing is misdelivered in that time: a pod sends to another node only what
  the datapath of its own node allows from its own, current pods, and a node
  delivers to a pod only what that pod's own declaration allows.
- **A node that loses the control plane keeps the set it last received**, as it
  keeps its containers. The control plane takes that node's containers out of
  the other nodes' sets, because it could not tell them of a change there.
  Connections with that node are closed until it reconnects.
- **After a control plane restart nothing is pushed for up to 60 seconds**
  while a connection waits for a node to reconnect, so the nodes keep the sets
  they have.
- **A connected node that does not answer** keeps its last answer for 3
  passes. After that its containers leave the other nodes' sets until it
  answers again.
- **After an agent restart** the agent has no remote endpoint until the control
  plane's push arrives on the new connection. A pinned datapath
  (`--netdp-pin-dir`) keeps the earlier ones until the agent's first sync; if
  that sync comes before the push, the connections across nodes are closed in
  between.
- **A node that reboots without the control plane** runs its containers and
  their network again from its own records (`workloadagent --restore-after`),
  but its connections across nodes stay closed until the control plane
  connects: its pods have new addresses, which only the control plane can tell
  the other nodes.
- **On each node a port has one owner**: a container of the node that declares
  it, or one of another node that lets a container of this node in. Two owners
  are not told apart by who may call them, and would cut each other's callers.
  `container apply` refuses the declaration that would bring a second owner to a
  node, also while the nodes are not connected (no `pod_subnet`). Give the two
  different ports.
  A conflict that is in the declarations already is not refused again on the
  same node, so its containers can still be changed. Two applies at the same moment can also
  bring one. The node then gives the port to neither, and its agent logs it
  (`netdp: remote endpoints`).
- **Packets have 20 bytes less room** than the node's interface (IPIP's header).
  The datapath tells a pod that sends a larger one (ICMP Fragmentation Needed),
  and the pod keeps to it: no MTU has to be set. For UDP see the limit below.

## Limits

- A UDP socket that leaves fragmenting to the kernel (Linux' default) gets no
  datagram of more than 1452 bytes through, with a 1500-byte interface: the
  datapath passes no fragments.
- The node address is the first address of the node's bound interface as its
  stats report it. The datapath sends from the interface's primary IPv4. On a
  node where the two differ (several addresses on the interface), the other
  nodes drop its packets.
- The path between nodes is neither encrypted nor authenticated. A node tells
  another node's pods apart by the outer source address, so whoever can send
  from a node's address on the nodes' segment can act as any pod of that node.
  The datapath can encrypt instead (next section), but nothing turns that on
  yet.
- A left-out connection shows in the control plane's log only, not in
  `container diff` or `node get`. A failed push shows as the node's
  `peer_endpoint` reconcile error.

## Encryption between nodes (datapath only)

`netdp.Datapath.RequireEncryption` sends these connections through WireGuard
instead of IPIP. **It cannot be declared yet**: the control plane does not
distribute the nodes' keys, and `workloadagent` does not call it. Until then
every node uses IPIP.

- **Node identity.** Each node has one WireGuard device, `kscale-wg`, whose
  public key is the node's identity (`workload.RemoteEndpoint.NodeKey`). The
  device accepts a pod's address as a source only from the key of the node that
  runs the pod. The `peer_ports` checks on top are the same as in IPIP.
- **No fallback to IPIP.** With encryption required, a container whose node has
  no key, or a key that another node reports too, is left out and reported.
  IPIP to a pod is dropped, and a datapath object that cannot encrypt is not
  loaded. So a node with an older agent has no connections with a node that
  requires encryption: upgrade every agent before turning it on. While the
  nodes switch one after another, connections between a switched node and one
  that has not switched are closed.
- **Key lifetime.** The private key is made on the node and exists only in the
  kernel's device. It survives an agent restart, not a reboot. After a reboot
  the connections wait for the control plane anyway, since the pods have new
  addresses.
  While the device exists, encryption stays required, whatever the agent has
  been told; `DisableEncryption` removes it.
- **MTU.** The device's MTU is the NIC's minus 60 (IPIP: minus 20). The pods
  learn it through path MTU discovery, as they do for IPIP.
- **What a node needs.** The kernel's `wireguard` module, one UDP port (the
  same on every node) reachable from the other nodes, and strict reverse path
  filtering on the device: it keeps the node's own stack from taking decrypted
  packets while the datapath's program is not attached. The agent sets
  `net.ipv4.conf.kscale-wg.rp_filter` to 1, so it must be able to write
  `/proc/sys/net`, and `net.ipv4.conf.all.rp_filter` must not be 2: the kernel
  uses the larger of the two. Loose filtering (2) is not accepted: without
  strict filtering `RequireEncryption`, an object load and an agent restart
  report an error or a warning and take the device down, so connections across
  nodes are closed.
- **Rolling back the agent.** An agent from before this feature does not know
  that encryption was required: once it loads its object, the node is back to
  IPIP. Before the rollback, call `DisableEncryption`. Otherwise the device
  `kscale-wg` stays with its key and peers. With `--netdp-pin-dir` it also stays
  up with its program, which goes on delivering to the pods by the declarations
  the old agent found, so a revoked `peer_ports` entry stays open to the other
  nodes' keys. To clean up after a rollback, remove the device
  (`ip link del kscale-wg`) and the pins `link_wg` and `prog_netdp_wg_ingress`.
  If the device is left, an agent that knows the feature requires encryption
  again from its next object load.
