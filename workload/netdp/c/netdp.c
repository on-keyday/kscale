// kscale workload datapath: steer VIP:<port> TCP/UDP into pod-network containers
// and send their replies straight back (DSR). Loaded and fed by workloadagent
// (workload/netdp); see notes/ai/2026_09_25_workload_pod_netns_ebpf_design.md.
//
//   netdp_ingress  (tcx ingress on the node's bound NIC)
//     IPIP from a known l4lb front, inner TCP/UDP to VIP:<(proto, port) in ports_in>
//       -> strip the outer IPv4, DNAT VIP -> pod IP, set pod/host-veth MACs,
//          bpf_redirect_peer into the pod, and records (or refreshes) the flow
//          (client IP, client port, pod IP, proto, VIP port) in netdp_flows
//          (netdp_flows_syn while the client has sent only a pure SYN).
//     IPIP from a known l4lb front, inner ICMP Fragmentation Needed to the VIP,
//     quoting a TCP segment from VIP:<port in ports_in> to a client whose flow
//     netdp_flows (or netdp_flows_syn) holds and has not expired
//       -> strip the outer IPv4, inner destination and quoted source VIP -> pod
//          IP, bpf_redirect_peer into the pod, so path MTU discovery works for
//          the replies below. The flow is not refreshed (RFC 7857 §7.1).
//     IPIP whose inner destination is a pod of this node (netdp_pod_veth): a peer
//     connection across nodes (see "peer ports across nodes" below); delivered
//     or dropped, never left to the kernel.
//     IPv6 in IPv4 (protocol 41) from a known l4lb front, inner TCP/UDP to the
//     IPv6 VIP, or ICMPv6 Packet Too Big about a reply from it: as IPIP above, to
//     the pod's IPv6 address (see "IPv6 VIP" below).
//     anything else -> TC_ACT_OK (popcache's kernel IPIP decap still handles it).
//
//   netdp_wg_ingress  (tcx ingress on the agent's WireGuard device, when peer
//   connections across nodes must be encrypted; see below)
//     a peer connection's packet -> as from IPIP above. Anything else ->
//     TC_ACT_SHOT.
//
//   netdp_egress   (tcx ingress on each pod's host-side veth = what the pod sends)
//     ARP -> TC_ACT_OK (the node resolves the pod's MAC).
//     IPv4 whose source is not the pod IP bound to this veth (netdp_pod_veth)
//       -> TC_ACT_SHOT: a pod cannot speak as another pod of the node, whose
//          ports and flows every check below is keyed by.
//     TCP/UDP to the pods' gateway (169.254.1.1) on a (proto, port) another pod
//     declared as a peer port (netdp_peer_ports), from a pod that declaration
//     names (netdp_peer_allow)
//       -> DNAT gateway -> that pod's IP, records the connection
//          (netdp_peer_flows, netdp_peer_flows_syn), bpf_redirect_peer into it.
//     TCP/UDP to another pod of the node (netdp_pod_veth), from a peer port of
//     the sender, on a connection recorded above, still allowed and recent,
//     not a pure TCP SYN
//       -> SNAT the sender's IP -> gateway, bpf_redirect_peer into the dialler.
//     The same two for a pod of another node (peer ports across nodes, below):
//     to gateway:port whose owner runs elsewhere (netdp_xpeer_ports), and the
//     answer to a dialler there (netdp_xpeer_pods), each IPIP to that node.
//     anything else to the gateway, another pod or a pod of another node
//     -> TC_ACT_SHOT. These come before the paths below. Re-checked on every
//     packet, so a removed declaration cuts live connections too.
//     TCP/UDP from <pod IP, proto, sport in ports_out>, not a pure TCP SYN,
//     to a client whose flow netdp_flows (or, for TCP, netdp_flows_syn) holds
//     and has not expired
//       -> SNAT pod IP -> VIP, bpf_redirect_neigh out of the bound NIC.
//       A declared port alone is not enough: a process bound to it could
//       otherwise start TCP connections or send UDP to anyone, from the VIP.
//     TCP from <pod IP, tcp, sport in local_out> (a local_ports reply to the
//       agent's relay on the node), addressed to one of the node's own
//       addresses (local_addrs) and not a pure SYN -> TC_ACT_OK, unchanged.
//     IPv6: the same for a reply from the IPv6 VIP's ports; the egress SNAT below for
//       what the pod starts (see "egress over IPv6"); nothing else.
//     anything else -> TC_ACT_SHOT: a pod starts nothing on its own — not to the
//       node's addresses (which the relay's host route makes reachable), not to
//       the LAN, not over ICMP
//       (notes/ai/2026_12_05_container_local_ports_design.md), unless the
//       egress SNAT below lets it out.
//     egress SNAT (a pod's own outbound TCP/UDP, declared per container as
//     "egress": proto, destination CIDR, optional port):
//       -> allowed when netdp_egress_allow holds a (pod IP, proto, port or 0,
//          destination prefix) entry for it, unless netdp_egress_except holds a
//          hard range for the destination, or a soft range longer than the
//          allow's prefix, or the destination is one of the node's addresses
//          or another pod of the node, or an l4lb front. Re-checked on every
//          packet in both directions, so a removed declaration cuts live
//          sessions too. A new session (netdp_snat) needs a pure SYN for TCP
//          and a pod under its quota (netdp_snat_over); its source port is
//          drawn from the pod's ports (netdp_snat_ports) and reserved in
//          netdp_snat_rev. SNAT pod IP:port -> node IP:port,
//          bpf_redirect_neigh out of the bound NIC.
//       -> also allowed to an address learned for a declared DNS name
//          (netdp_egress_learned, over IPv6 netdp_egress_learned6), which no
//          except range contains. Once the
//          address has expired, only sessions that exist go on.
//       -> never, by either way, for a pod with a limit in netdp_egress_max_age
//          once the control plane last confirmed the declarations
//          (netdp_confirmed) longer ago than that. Checked on every packet in
//          both directions, so sessions stop too, whether an agent runs or not.
//
//   netdp_ingress, non-IPIP TCP/UDP to the SNAT address and a port in the SNAT
//   range whose netdp_snat_rev entry points at a live session that is still
//   allowed
//     -> DNAT back to pod IP:port, bpf_redirect_peer into the pod. If it is a DNS
//        answer from a server the pod's declaration trusts (netdp_egress_dns)
//        about a name it allows (netdp_egress_names), the addresses in it are
//        put into netdp_egress_learned or netdp_egress_learned6 first
//        (dns_learn), so the pod never knows an address before it may dial it.
//   netdp_ingress, an ICMP error (Destination Unreachable, Time Exceeded,
//   Parameter Problem) to the SNAT address whose quoted packet is one of those
//   sessions' (by the same checks as a reply; the error's own source may be any
//   router on the path, but not the node or one of its pods)
//     -> outer destination and quoted source address and port back to the pod's,
//        bpf_redirect_peer into the pod (RFC 5508 REQ-4), so path MTU discovery
//        and unreachable ports work for the pod. The session is not refreshed
//        (RFC 7857 §7.1).
//     anything else -> TC_ACT_OK (the node's own traffic). IPv6: the same two, for the
//     node's IPv6 SNAT address.
//
// Peer ports across nodes. A pod dials a peer port at gateway:port wherever its
// owner runs. When the owner is on another node, the dialler's node DNATs the
// gateway to the owner's pod IP, records the connection (netdp_peer_flows) and
// sends the packet in IPIP (RFC 2003) from its own address (the egress SNAT
// source) to the owner's node, out of the bound NIC. The packets between the
// nodes carry the two pods' own addresses. The owner's node delivers it when
// netdp_xpeer_pods places the inner source on the outer source and the owner's
// declaration names it (netdp_peer_allow), and records the connection
// (netdp_xpeer_flows). The owner's answer goes back in IPIP the same way; the
// dialler's node delivers it on the recorded connection with its source turned
// back into the gateway. As between the pods of one node, nothing else passes,
// and every packet is checked again. In IPIP the LAN between the nodes is
// trusted: nothing is encrypted, as for the l4lb's IPIP, and whoever can send
// from a node's address speaks for its pods. When the agent requires
// encryption (netdp_xpeer_cfg), the packets go through a WireGuard device
// instead, as they are, with no IPIP header: the device encrypts to the key of
// the destination pod's node and accepts a source only from the key of its
// node, and IPIP to a pod is dropped. The checks above stay the same.
// The outer header takes 20
// bytes the pod's link MTU (by default the NIC's) does not leave: a packet
// that would not fit the NIC once encapsulated is not fragmented but answered,
// before any rewrite, with ICMP Fragmentation Needed from the gateway carrying
// the NIC's MTU minus 20 (xpeer_fit, too_big_answer), so the pod's path MTU
// discovery learns the tunnel's MTU (RFC 4459, RFC 1191): TCP sizes its
// segments by it, a UDP socket that sets DF on everything (IP_PMTUDISC_DO)
// gets EMSGSIZE for larger datagrams. For WireGuard the same answer carries its
// device's MTU (the NIC's minus 60). A UDP socket on the default
// (IP_PMTUDISC_WANT) fragments them itself, and fragments are not passed
// (above). GSO segments that fit are sized on the way out instead.
//
// Whatever is dropped, by any of the programs, is counted by its reason and recorded
// in netdp_drops with its addresses and ports (see "what was dropped" below).
//
// The VIP NAT is stateless: (proto, port) maps 1:1 to one pod, so no conntrack.
// The egress SNAT keeps per-session state (netdp_snat, netdp_snat_rev).
// The flow table only gates replies; it never changes how a packet is rewritten.
// Only what the client sends (ingress) creates or refreshes a flow: a pod that
// keeps sending cannot keep its flow alive.
// A UDP checksum of 0 means "not computed" and stays 0 (BPF_F_MARK_MANGLED_0).
//
// IPv6 VIP. A pod is known by its IPv4 address everywhere here; its IPv6 address
// (netdp_pod_ip6, a pod may have none) serves the IPv6 VIP and the egress. The ports are
// those of the IPv4 VIP. Peer ports and local_ports stay IPv4. As on the
// l4lb, only TCP/UDP right behind the fixed IPv6 header is steered: extension
// headers and fragments are left to the kernel. Of ICMPv6, only Packet Too Big
// about a pod's TCP reply is passed on (ingress_vip6_icmp).
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef BPF_F_ADJ_ROOM_DECAP_L3_IPV4
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV4 (1ULL << 7)
#endif

#ifndef BPF_F_ADJ_ROOM_DECAP_L3_IPV6
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV6 (1ULL << 8)
#endif

#define IP_DF 0x4000
#define IP_MF 0x2000
#define IP_OFFSET 0x1FFF

// ICMPv4 error types whose body quotes the packet that caused them (RFC 792).
// Not from <linux/icmp.h>, which pulls in libc headers a BPF target lacks.
#define ICMP_DEST_UNREACH 3
#define ICMP_TIME_EXCEEDED 11
#define ICMP_FRAG_NEEDED 4  // code of ICMP_DEST_UNREACH (RFC 792)
#define ICMP_PARAMETERPROB 12
// ICMPv6 error types (RFC 4443), 1 to 4.
#define ICMPV6_DEST_UNREACH 1
#define ICMPV6_PKT_TOOBIG 2
#define ICMPV6_PARAMPROB 4

// The fixed head of an ICMPv4 or ICMPv6 message: type, code, checksum and 4 bytes
// that depend on the type (for Fragmentation Needed and Packet Too Big, the
// next-hop MTU).
struct icmp_head {
  __u8 type;
  __u8 code;
  __u16 checksum;
  __u32 rest;
};

struct config {
  __u32 vip;          // network order; 0 = unset (steer nothing)
  __u32 nic_ifindex;  // bound NIC for replies; 0 = unset
};

struct port_key {
  __u8 proto;
  __u8 pad;
  __u16 port;  // network order
};

struct pod_dest {
  __u32 ifindex;  // host-side veth
  __u32 pod_ip;   // network order
  __u8 pod_mac[ETH_ALEN];
  __u8 host_mac[ETH_ALEN];
};

struct out_key {
  __u32 pod_ip;  // network order
  __u8 proto;
  __u8 pad;
  __u16 port;  // network order (the pod's source port)
};

// Append only: the agent reads the counters by index, and netdp_drops, which goes
// from one object to the next, holds these as the reason of a drop.
enum counter {
  C_IN_STEERED,     // decapped + redirected into a pod
  C_IN_NOT_LB_SRC,  // IPIP whose outer source is not a known l4lb (left alone)
  C_IN_NO_PORT,     // IPIP to VIP from an l4lb but no pod owns the port (left alone)
  C_IN_ERR,         // a helper failed, mid-rewrite or (pull_headers) before it (dropped)
  C_OUT_SNAT,       // reply SNATed + redirected out
  C_OUT_ERR,
  C_OUT_LOCAL,      // local_ports reply passed to the node's relay
  C_OUT_DENIED,     // anything else the pod sent (dropped)
  C_OUT_NO_FLOW,    // from a VIP or peer port, but to no client or dialler heard of recently (dropped)
  C_OUT_EGRESS,     // a pod's own outbound packet, SNATed to the node + redirected out
  C_OUT_EGRESS_FULL,  // allowed, but no free SNAT port, or another pod just took it, or no room for a new session (dropped)
  C_IN_EGRESS,      // a reply to an egress session, DNATed + redirected into the pod
  C_IN_EGRESS_STALE,  // to a reserved SNAT port whose session expired or moved (left alone)
  C_PEER_OUT,       // a pod's packet to a peer port of another pod, DNATed + redirected into it
  C_PEER_REPLY,     // that pod's reply, SNATed to the gateway + redirected back
  C_IN_EGRESS_ICMP,   // an ICMP error about an egress session, rewritten + redirected into the pod
  C_IN_EGRESS_ICMP_STALE,  // an ICMP error quoting a SNAT port no live, allowed session holds (left alone)
  C_XPEER_OUT,      // a pod's packet to a peer port whose owner is on another node, DNATed + encapsulated to that node
  C_XPEER_REPLY,    // a pod's reply to a dialler on another node, encapsulated to that node
  C_XPEER_IN,       // IPIP from another node's dialler to a peer port here, decapped + redirected into the owner
  C_XPEER_IN_REPLY, // IPIP answering a dialler here, decapped, SNATed to the gateway + redirected into it
  C_XPEER_IN_DENIED,  // any other IPIP to a pod of this node (dropped)
  C_XPEER_TOO_BIG,  // a peer packet that would not fit the link once encapsulated (answered to the pod with Fragmentation Needed)
  C_IN_VIP_ICMP,    // a Fragmentation Needed or Packet Too Big about a reply from the VIP, decapped, rewritten + redirected into the pod
  C_IN_VIP_ICMP_STALE,  // a Fragmentation Needed or Packet Too Big quoting a pod's VIP port, but no live flow (left alone)
  C_DNS_LEARNED,    // an allow added for an address in a DNS answer (one per address, proto and port)
  C_DNS_REFUSED,    // an address in a DNS answer that is never opened by name (an except range, the node, a pod, an l4lb)
  C_DNS_FULL,       // an allow not added: the pod's quota or the table is full
  C_OUT_EGRESS_EXPIRED,  // a new session to a learned address whose TTL has passed (dropped)
  C_IN_NO_POD_IP6,  // to the IPv6 VIP and a pod's port, but the pod has no IPv6 address (left alone)
  C_DROP_UNRECORDED,  // a dropped packet that is in no entry of netdp_drops (its interface's quota or the table is full)
  C_OUT_EGRESS_LAPSED,  // allowed, but the declarations are older than the pod's limit (dropped)
  C_DNS_TRUNCATED,  // a truncated answer about a declared name: the pod asks again over TCP, which is not read
  C_MAX,
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct config);
} netdp_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 256);
  __type(key, __u32);  // l4lb front IPv4, network order
  __type(value, __u8);
} netdp_lb_srcs SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct port_key);
  __type(value, struct pod_dest);
} netdp_ports_in SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct out_key);
  __type(value, __u8);
} netdp_ports_out SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct out_key);
  __type(value, __u8);
} netdp_local_out SEC(".maps");

// Which host veth each pod IP belongs to (kept by the agent): the egress
// program, shared by every pod veth, takes the IPv4 source as the pod's
// identity only on the veth bound to it. An IP with no entry sends nothing
// (fail closed: an agent that does not fill this map opens no pod).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);    // pod IPv4, network order
  __type(value, __u32);  // host-side veth ifindex
} netdp_pod_veth SEC(".maps");

// The node's own IPv4 addresses (kept by the agent): a local_ports reply may
// only be addressed to one of them. Without this, on a node with forwarding on,
// a LAN host routing the pod subnet via the node would get its answers.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 256);
  __type(key, __u32);  // network order
  __type(value, __u8);
} netdp_local_addrs SEC(".maps");

// A flow the ingress steered into a pod, keyed as the client sent it. The pod's
// reply carries the same values with the addresses and ports swapped.
// The agent hands these tables to the next object when their type and sizes
// match (it cannot see field order): change this layout -> rename the maps.
struct flow_key {
  __u32 client_ip;  // network order
  __u32 pod_ip;     // network order
  __u16 client_port;  // network order
  __u16 port;         // network order (the VIP port = the pod's port)
  __u8 proto;
  __u8 pad[3];
};

// Value: bpf_ktime_get_coarse_ns() when the client was last seen (refreshed at
// most every FLOW_REFRESH_NS). LRU: when full, the least recently used flow is
// evicted; its replies are dropped until the client's next packet re-creates it.
// The agent hands this map from one object to the next (LoadObject), so a swap
// does not drop the replies of live flows.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct flow_key);
  __type(value, __u64);
} netdp_flows SEC(".maps");

// Flows whose first packet seen was a pure TCP SYN (a handshake in progress):
// kept apart so a SYN flood with spoofed sources, the cheapest flood there is,
// evicts only other half-open entries and never an established flow. The
// client's next packet (its ACK) moves the flow to netdp_flows.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct flow_key);
  __type(value, __u64);
} netdp_flows_syn SEC(".maps");

// The IPv6 VIP, set by the agent. All zero: none (steer no IPv6).
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct in6_addr);
} netdp_vip6 SEC(".maps");

// The IPv6 address of each pod that has one, by its IPv4 address (kept by the
// agent). The last 4 bytes of the IPv6 address are the IPv4 one
// (podnet.PodIPv6), so the egress finds the pod from an IPv6 source here too.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, struct in6_addr);
} netdp_pod_ip6 SEC(".maps");

// flow_key of a client of the IPv6 VIP, and its two tables, which work like
// netdp_flows and netdp_flows_syn. The agent hands them on likewise.
struct flow6_key {
  struct in6_addr client_ip;
  __u32 pod_ip;       // the pod's IPv4 address, network order
  __u16 client_port;  // network order
  __u16 port;         // network order
  __u8 proto;
  __u8 pad[3];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct flow6_key);
  __type(value, __u64);
} netdp_flows6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct flow6_key);
  __type(value, __u64);
} netdp_flows6_syn SEC(".maps");

// How long a flow stays valid after the client's last packet, set by the agent.
// 0 means expired at once (fail closed: an unfilled entry passes no reply).
struct flow_cfg {
  __u64 tcp_timeout_ns;
  __u64 udp_timeout_ns;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct flow_cfg);
} netdp_flow_cfg SEC(".maps");

#define FLOW_REFRESH_NS 1000000000ULL  // 1s: well below any timeout

// ---- egress SNAT ----

// What a pod may start, kept by the agent from each container's "egress"
// declaration: (pod IP, proto, destination port, destination prefix). A rule
// for every port is stored with port 0, so a packet takes two lookups (its port,
// then 0). The pod IP, proto and port are always matched whole: prefixlen is
// 64 + the destination prefix length. Value: the destination prefix length, with
// EGRESS_ALLOW_TRUSTED and EGRESS_ALLOW_TRUSTED6 on UDP port 53 of a server whose
// answers are believed.
struct egress_allow_key {
  __u32 prefixlen;
  __u32 pod_ip;  // network order
  __u8 proto;
  __u8 pad;
  __u16 port;  // network order; 0 = every port
  __u32 dst;   // network order
};

#define EGRESS_ALLOW_FIXED_BITS 64

// See dns_cfg.marked. An object from before this bit takes the value for a prefix
// longer than 32, which passes the same checks as the 32 it stands on.
#define EGRESS_ALLOW_TRUSTED 0x80
// The same for the server's AAAA records, and what was learned from them. An agent that
// has the names but not netdp_egress_learned6 would leave that map as it is when it takes
// the maps over, also for the next pod with the pod IP; but it writes the allows without
// this bit at its first sync.
#define EGRESS_ALLOW_TRUSTED6 0x40
#define EGRESS_ALLOW_MARKS (EGRESS_ALLOW_TRUSTED | EGRESS_ALLOW_TRUSTED6)

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 8192);
  __type(key, struct egress_allow_key);
  __type(value, __u8);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_allow SEC(".maps");

// How old the declarations may be for a pod's egress, in nanoseconds, kept by the
// agent. A pod without an entry has no limit, so the agent writes an entry
// before the allows of its pod.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, __u64);
} netdp_egress_max_age SEC(".maps");

// When the control plane last confirmed the declarations these maps hold, set by
// the agent: bpf_ktime_get_boot_ns, which goes on while the node is suspended.
// 0: not since the node booted.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} netdp_confirmed SEC(".maps");

// Destinations carved out of every allow (kept by the agent, the same for all
// pods): a hard range is never reachable (loopback, link-local, multicast, ...);
// a soft range (private address space: the node's LAN, the control plane) is
// reachable only through an allow whose prefix is at least as long as the range's.
struct egress_except_key {
  __u32 prefixlen;
  __u32 dst;  // network order
};

struct egress_except {
  __u8 hard;
  __u8 bits;  // the range's prefix length
};

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 256);
  __type(key, struct egress_except_key);
  __type(value, struct egress_except);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_except SEC(".maps");

// The source the egress SNAT puts on a pod's packets (the bound NIC's address)
// and the source ports it may hand out, host order, set by the agent. A port
// range that the node's own sockets do not use keeps the replies of the two
// apart. All zero: no SNAT (fail closed). The timeouts of the sessions that are
// not established (see snat_val.state); established ones use netdp_flow_cfg.
struct snat_cfg {
  __u32 snat_ip;  // network order
  __u16 port_lo;
  __u16 port_hi;
  __u64 tcp_transitory_ns;  // TCP before the first reply, and once closing
  __u64 udp_unreplied_ns;   // UDP before the first reply
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct snat_cfg);
} netdp_snat_cfg SEC(".maps");

// An egress session as the pod sees it. The agent hands this and
// netdp_snat_rev to the next object like the flow tables: change a layout ->
// rename the map. Both tables are plain hashes, not LRU: an entry leaves only
// when its session is over (the agent's sweep, netdp.SweepSNAT, or a takeover
// of an expired port), never because other sessions pushed it out, so one
// pod's traffic cannot evict another pod's session or hand its port to someone
// else.
struct snat_key {
  __u32 pod_ip;     // network order
  __u32 remote_ip;  // network order
  __u16 pod_port;     // network order
  __u16 remote_port;  // network order
  __u8 proto;
  __u8 pad[3];
};

// Value: when the pod last sent (bpf_ktime_get_coarse_ns, refreshed at most
// every FLOW_REFRESH_NS), the SNAT port and the session's state. Only the pod's
// packets refresh a session (RFC 4787 REQ-6: outbound refresh). It expires
// after the timeout of its state: established (a reply seen, no FIN/RST) uses
// netdp_flow_cfg (TCP 2h4m, RFC 5382 REQ-5; UDP 5m); the rest use snat_cfg.
struct snat_val {
  __u64 seen;
  __u16 snat_port;  // network order
  __u8 state;       // SNAT_*
  __u8 moved;       // 1: the session had another SNAT port before, which was not recorded
  __u32 created;    // when it began, in SNAT_TICK_SHIFT ticks; 0: not known
};

// The agent records who had which SNAT port when (workload/egresslog). This
// table is the part of the record about the sessions that are not over: a packet
// leaves only once its session is in here, and only the agent, which records it
// first, takes a session out. What the datapath replaces keeps its created, and
// its port unless another session has taken that over; then moved is set.
// moved and created were padding (0) in earlier objects, so the table goes from
// one of those to this one: created 0 is a session that such an object began.
#define SNAT_TICK_SHIFT 26  // 67 ms; 32 bits of it are 9 years of uptime (netdp.snatTickShift)

#define SNAT_NEW 0      // no reply yet
#define SNAT_REPLIED 1  // the remote answered
#define SNAT_CLOSING 2  // TCP: a FIN or RST seen in either direction

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct snat_key);
  __type(value, struct snat_val);
} netdp_snat SEC(".maps");

// The same session as a reply carries it: the reservation of the SNAT port for
// this remote endpoint. An entry is valid only while netdp_snat holds its
// session with the same port and unexpired; each side checks the other.
struct snat_rev_key {
  __u32 remote_ip;  // network order
  __u32 snat_ip;    // network order
  __u16 remote_port;  // network order
  __u16 snat_port;    // network order
  __u8 proto;
  __u8 pad[3];
};

struct snat_rev {
  __u32 pod_ip;   // network order
  __u32 ifindex;  // the pod's host veth
  __u16 pod_port;  // network order
  __u8 pod_mac[ETH_ALEN];
  __u8 host_mac[ETH_ALEN];
  __u8 pad[2];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct snat_rev_key);
  __type(value, struct snat_rev);
} netdp_snat_rev SEC(".maps");

// Pods that may open no new session for now, set by the agent's sweep when a
// pod holds more sessions than its quota (in all, or to one remote endpoint).
// For the table as a whole see also netdp_snat_limit.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, __u8);
} netdp_snat_over SEC(".maps");

// How the pods share netdp_snat (netdp/snat_share.go). Each pod with egress has
// room of its own that no other pod can take, and beyond it uses what is left of a
// part for all, no more than it leaves there (snat_room). How many sessions one pod may
// have in all is netdp_snat_over's: a count of those opened says nothing about how many
// of them are still open. Decided here for each new session: the agent looks every half
// minute, and one pod can fill the table in less.
//
// The programs only count the sessions opened, and the agent only writes up to
// which count they may go on, from the sessions its sweep found: neither writes
// what the other does, so no session is lost from the count. Two CPUs may open one
// too many at the same time; the agent leaves some of the table out for that.
// Without a sweep the counts reach any limit in time, whatever is still open. So a
// limit lapses (valid), and then, as without an entry in netdp_snat_limit, a pod has
// no limit but the table's size: while the agent is down, or is one from before this map.
struct snat_limit {
  __u64 own;   // sessions opened (netdp_snat_opened) up to which its own room lasts; of the only pod: all there is
  __u64 valid;  // until when this holds (bpf_ktime_get_coarse_ns)
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, struct snat_limit);
} netdp_snat_limit SEC(".maps");

// Made by the agent, before the pod's limit.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, __u64);
} netdp_snat_opened SEC(".maps");

#define SNAT_SHARED_OPENED 0  // sessions opened in the shared part, counted here
#define SNAT_SHARED_MOST 1    // up to which count there is room, set by the agent

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, __u64);
} netdp_snat_shared SEC(".maps");

// The SNAT ports a pod may draw from, for each remote endpoint alike: a range of its
// own, that no other pod draws from, and one for all (netdp/snat_block.go). So what one
// pod opens to an endpoint cannot take the last port of another, without a count per
// endpoint. A pod without an entry draws from the whole range of netdp_snat_cfg: under
// an agent from before this map.
struct snat_ports {
  __u16 own_lo;  // host order, like the rest
  __u16 own_n;   // how many; 0: none
  __u16 shared_lo;
  __u16 shared_n;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, struct snat_ports);
} netdp_snat_ports SEC(".maps");

// ---- egress by DNS name ----

// A name a pod's declaration allows, kept by the agent. name is in wire format
// (RFC 1035 section 3.1: length-prefixed labels and the root's 0), lower case,
// padded with zeros; wildcard: it stands for every name below it, not for
// itself. Whole names are compared, not a hash of them: a pod could search for
// a name of its own that collides.
#define DNS_NAME_WORDS 32  // 256 bytes; a name has at most 255
struct egress_name_key {
  __u32 pod_ip;  // network order
  __u32 wildcard;
  __u64 name[DNS_NAME_WORDS];
};

// What the name is allowed on: r[0..n-1], those of the wildcards above it
// included (the most specific entry decides alone). owner identifies the entry to
// the agent, which removes what was learned through it with it.
#define DNS_RULES 8  // workload.MaxEgressRulesPerName
struct egress_name_rule {
  __u16 port;  // network order; 0 = every port
  __u8 proto;
  __u8 pad;
};

struct egress_name {
  __u64 owner;
  __u32 n;
  __u32 pad;
  struct egress_name_rule r[DNS_RULES];
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, struct egress_name_key);
  __type(value, struct egress_name);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_names SEC(".maps");

// The DNS servers whose answers a pod's declaration trusts, kept by the agent.
struct egress_dns_key {
  __u32 pod_ip;     // network order
  __u32 server_ip;  // network order
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, struct egress_dns_key);
  __type(value, __u8);
} netdp_egress_dns SEC(".maps");

// An address a pod learned for a declared name. Apart from netdp_egress_allow,
// which the agent makes equal to the declarations at every sync and which all
// pods share: learned entries cannot use it up. A plain hash, like the session
// tables: no pod pushes out another's. The agent's sweep removes an entry once
// it has expired and no session uses it. The agent hands this map and
// netdp_egress_learned_n to the next object like the flow tables: change a
// layout -> rename the map.
struct learned_key {
  __u32 pod_ip;  // network order
  __u32 dst;     // network order
  __u16 port;    // network order; 0 = every port
  __u8 proto;
  __u8 pad;
};

struct learned {
  __u64 expires;  // bpf_ktime_get_coarse_ns
  __u64 owner;    // egress_name.owner of the entry it was learned through
  __u32 server_ip;  // the DNS server that said so, network order
  __u32 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32768);
  __type(key, struct learned_key);
  __type(value, struct learned);
} netdp_egress_learned SEC(".maps");

// How many entries of netdp_egress_learned each pod holds: counted up here,
// recounted by the agent's sweep.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, __u32);
} netdp_egress_learned_n SEC(".maps");

// The same two for the IPv6 addresses, from AAAA records. With a count of their own, so
// that they take no room from the IPv4 ones: most programs ask for both families, and dial
// one. An entry counts only while the server has EGRESS_ALLOW_TRUSTED6.
struct learned6_key {
  __u32 pod_ip;  // network order
  struct in6_addr dst;
  __u16 port;  // network order; 0 = every port
  __u8 proto;
  __u8 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 32768);
  __type(key, struct learned6_key);
  __type(value, struct learned);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_learned6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, __u32);
} netdp_egress_learned6_n SEC(".maps");

// Bounds on what is learned, set by the agent. All zero: nothing (fail closed).
// marked: the agent puts EGRESS_ALLOW_TRUSTED on the allows of the servers it
// trusts, and a server without it is not believed, nor what it said before. An agent
// from before egress by name that takes these maps over knows neither the names nor
// what was learned, and would leave both in force for whoever has the pod IP next. But
// it writes the allows at each sync, without the mark. 0: an agent that has the names
// but not the mark (this was padding).
struct dns_cfg {
  __u64 min_ttl_ns;
  __u64 max_ttl_ns;
  __u32 pod_max;  // entries per pod of netdp_egress_learned, and of netdp_egress_learned6
  __u32 marked;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct dns_cfg);
} netdp_dns_cfg SEC(".maps");

// ---- egress over IPv6 ----
//
// A session to an IPv6 address is one of netdp_snat, like those to IPv4: with the same
// ports, limits, sweep and record, so that a pod has them once and not once per family.
// Its keys have 4 bytes for an address, so an IPv6 address stands in them by an ID out of
// 240.0.0.0/4, which no IPv4 session has (a hard range of netdp_egress_except): that of
// the remote end from netdp_remote6, that of the node's address from netdp_snat6_cfg.
// What a pod may reach is looked up by the address itself, on every packet.

// As netdp_egress_allow, with IPv6 prefixes. An entry counts only while the pod has the
// mark in netdp_egress_allow: proto IPPROTO_IPV6, port 0, destination 0.0.0.0/32. An agent
// from before this map that takes the maps over would leave the entries here in force,
// also for the next pod with the pod IP; but it deletes the mark at its first sync, as an
// allow that nobody declares.
struct egress_allow6_key {
  __u32 prefixlen;
  __u32 pod_ip;  // network order
  __u8 proto;
  __u8 pad;
  __u16 port;  // network order; 0 = every port
  struct in6_addr dst;
};

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 8192);
  __type(key, struct egress_allow6_key);
  __type(value, __u8);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_allow6 SEC(".maps");

// As netdp_egress_except. The node's networks are soft ranges here, too: they have
// addresses of the internet, so no fixed range has them.
struct egress_except6_key {
  __u32 prefixlen;
  struct in6_addr dst;
};

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 1024);
  __type(key, struct egress_except6_key);
  __type(value, struct egress_except);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_except6 SEC(".maps");

// The node's own IPv6 addresses (kept by the agent).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct in6_addr);
  __type(value, __u8);
} netdp_local_addrs6 SEC(".maps");

// The IPv6 source of the egress SNAT, set by the agent. id 0: none (nothing leaves).
struct snat6_cfg {
  struct in6_addr addr;
  __u32 id;  // stands for addr in snat_rev_key.snat_ip
  __u32 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct snat6_cfg);
} netdp_snat6_cfg SEC(".maps");

// The ID of each remote IPv6 address (snat_key.remote_ip), and the reverse, which makes
// sure that no two addresses share one and tells the agent the address of a session.
// The programs add an address with its first session (remote6_id), the agent's sweep
// removes it once no session has it. The agent hands the two to the next object together
// with netdp_snat. More than netdp_snat holds: an address stays until a sweep.
struct remote6 {
  __u64 seen;  // bpf_ktime_get_coarse_ns, when a pod last sent there (as snat_val.seen)
  __u32 id;
  __u32 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 131072);
  __type(key, struct in6_addr);
  __type(value, struct remote6);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_remote6 SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 131072);
  __type(key, __u32);
  __type(value, struct in6_addr);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_remote6_addr SEC(".maps");

// Working memory of dns_learn, too large for the stack. A tc program is not
// interrupted by another one on its CPU.
struct dns_scratch {
  struct egress_name_key key;
  struct egress_name rules;  // of the name the answer is about
  __u64 now;
  __u64 min_ttl_ns;
  __u64 max_ttl_ns;
  __u32 pod_max;
  __u32 pod_ip;  // network order
  __u32 off;     // where the walk is in the frame
  __u32 end;     // where the IPv4 packet ends
  __u32 q_end;   // where the question's name ends (0: not found)
  __u32 left;    // answer records not read yet
  __u32 ttl;     // the lowest TTL read so far, seconds
  __u32 server_ip;  // network order
  __u32 qtype;      // DNS_TYPE_*: what was asked for, and the records that are read
  struct learned6_key key6;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct dns_scratch);
} netdp_dns_scratch SEC(".maps");

// How many ports, from a random one on, a new session tries in each of its pod's two
// ranges (netdp_snat_ports) before it is dropped.
#define SNAT_TRIES 8

// ---- peer ports (pod to pod on this node) ----

// The pods' gateway (podnet.GatewayIP, 169.254.1.1), network order: assigned to
// no interface, every pod reaches it through its host veth. A pod dials another
// pod's peer port at gateway:port, so its configuration does not change when
// the other pod is made again under a new IP.
#define PEER_GW_ADDR bpf_htonl(0xA9FE0101)

// Which pod owns a peer port (proto, port) on the gateway address, kept by the
// agent from each container's "peer_ports" declaration: one pod per (proto,
// port) on the node, as for the VIP ports.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct port_key);
  __type(value, struct pod_dest);
} netdp_peer_ports SEC(".maps");

// Who may reach a peer port: (source pod IP, owner pod IP, proto, port), kept
// by the agent from the owner's declaration with each named container resolved
// to its pod IP on this node. The owner is in the key, so an allow never
// carries over to the next owner of the port.
struct peer_allow_key {
  __u32 src_ip;  // network order
  __u32 dst_ip;  // network order (the owner)
  __u8 proto;
  __u8 pad;
  __u16 port;  // network order
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, struct peer_allow_key);
  __type(value, __u8);
} netdp_peer_allow SEC(".maps");

// A connection to a peer port, keyed like netdp_flows (client = the dialling
// pod, pod = the owner, port = the peer port). Value: when the dialling pod
// last sent (only its packets refresh it) and where its reply goes: the host
// veth the packet came in on and the MACs it carried. Two tables, as for the
// VIP flows: a pure SYN goes to the half-open one, so a SYN flood evicts no
// established connection. Other packets of a dialler (UDP, TCP after the SYN)
// can still evict other pods' entries from the LRU; an evicted connection's
// replies are dropped until its dialler sends again (any packet records it
// anew). The agent carries both tables across an object swap.
struct peer_flow {
  __u64 seen;
  __u32 ifindex;  // the dialling pod's host veth
  __u8 pod_mac[ETH_ALEN];
  __u8 host_mac[ETH_ALEN];
  __u8 pad[6];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct flow_key);
  __type(value, struct peer_flow);
} netdp_peer_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct flow_key);
  __type(value, struct peer_flow);
} netdp_peer_flows_syn SEC(".maps");

// ---- peer ports across nodes ----

// Peer ports whose owner runs on another node: (proto, port) on the gateway
// address -> the owner's pod IP (network order), kept by the agent from the
// owner's declaration when it names a pod of this node. A (proto, port) is in
// this map or in netdp_peer_ports, never in both: the gateway ports this node's
// pods can dial have one owner each, wherever it runs. Who may dial it is in
// netdp_peer_allow, as for an owner on this node.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct port_key);
  __type(value, __u32);
} netdp_xpeer_ports SEC(".maps");

// The pods on other nodes that a declaration here names, or whose declaration
// names a pod here: pod IP -> the node it runs on (the IPv4 address that
// node's datapath encapsulates from and receives on), network order. Kept by
// the agent from what the control plane reports. IPIP is accepted for a pod of
// this node only when its inner source is in here and its outer source is
// that pod's node, so a node speaks only for its own pods.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u32);
  __type(value, __u32);
} netdp_xpeer_pods SEC(".maps");

// How the packets between the nodes travel, set by the agent (wg.go). All zero:
// IPIP. required: only through the WireGuard device wg_ifindex, whose peers are
// the nodes' keys; IPIP is then neither sent nor accepted for a pod, and with
// wg_ifindex 0 nothing passes (fail closed). There is no "WireGuard if the
// other node has a key": that would send in the clear without anyone noticing.
struct xpeer_cfg {
  __u32 required;
  __u32 wg_ifindex;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct xpeer_cfg);
} netdp_xpeer_cfg SEC(".maps");

// A connection a pod on another node opened to a peer port here, keyed like
// netdp_peer_flows (client = the remote dialler, pod = the owner here). Value:
// when the dialler last sent (only its packets refresh it) and the node it
// sent from: the owner's answer goes back only while netdp_xpeer_pods still
// places the dialler there. Two tables, as for the other flows: a pure SYN
// goes to the half-open one. The agent carries both across an object swap.
// The connections pods here open to an owner on another node are recorded in
// netdp_peer_flows, as for an owner here.
struct xpeer_flow {
  __u64 seen;
  __u32 node_ip;  // network order
  __u32 pad;
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct flow_key);
  __type(value, struct xpeer_flow);
} netdp_xpeer_flows SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct flow_key);
  __type(value, struct xpeer_flow);
} netdp_xpeer_flows_syn SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, C_MAX);
  __type(key, __u32);
  __type(value, __u64);
} netdp_counters SEC(".maps");

static __always_inline void count(__u32 c) {
  __u64 *v = bpf_map_lookup_elem(&netdp_counters, &c);
  if (v) *v += 1;
}

// TCP and UDP both start with the source and destination ports.
struct l4_ports {
  __u16 source;
  __u16 dest;
};

// ---- what was dropped ----

// Every dropped packet is counted in netdp_counters by its reason alone.
// netdp_drops says which ones they were: one entry for each interface, reason,
// source, destination, protocol and destination port, counted here and read by
// the agent (Datapath.Drops). Addresses are IPv6, an IPv4 one as ::ffff:a.b.c.d;
// what could not be read is 0.
struct drop_key {
  struct in6_addr src;
  struct in6_addr dst;
  __u32 ifindex;  // where the packet came in: the pod's host veth for what a pod sent
  __u16 dport;    // network order; 0 = none (not TCP or UDP, or a later fragment)
  __u8 proto;
  __u8 reason;  // enum counter
};

struct drop_val {
  __u64 first;  // bpf_ktime_get_coarse_ns
  __u64 last;
  __u64 packets;
  __u16 sport;      // of the last packet, network order
  __u8 tcp_flags;  // of the last packet
  __u8 pad[5];
};

// A plain hash with a quota per interface, like netdp_egress_learned: a pod that
// scans fills its own share and hides no other pod's drops. The agent's sweep
// removes what is old and makes room for an interface at its quota. The agent
// hands both maps to the next object like the flow tables: change a layout ->
// rename the map.
#define DROPS_PER_IF 128  // netdp.dropsPerIf
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, struct drop_key);
  __type(value, struct drop_val);
} netdp_drops SEC(".maps");

// How many entries of netdp_drops each interface holds: counted up here,
// recounted by the agent's sweep.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // ifindex
  __type(value, __u32);
} netdp_drops_n SEC(".maps");

#define V4_MAPPED bpf_htonl(0xffff)

// What the paths below return for a packet they drop: the reason, which verdict
// turns into TC_ACT_SHOT where the program ends.
#define DROP_BASE 0x100
#define DROP(reason) (DROP_BASE + (reason))
// What egress_ipv4 returns for a packet that is the egress SNAT's (egress_snat).
#define OWN_OUTBOUND 0x200

// drop_addrs reads the IP header at off (from the network header: the packet may
// have no Ethernet header) into k. Returns where the header after it starts, or 0
// with k unchanged when there is no readable IP header. *later: a fragment other
// than the first, which has no ports.
static __always_inline __u32 drop_addrs(struct __sk_buff *skb, __u32 off, struct drop_key *k, int *later) {
  union {
    struct iphdr v4;
    struct ipv6hdr v6;
  } h = {};
  if (bpf_skb_load_bytes_relative(skb, off, &h.v4, sizeof(h.v4), BPF_HDR_START_NET)) return 0;
  if (h.v4.version == 4 && h.v4.ihl >= 5) {
    __builtin_memset(&k->src, 0, sizeof(k->src));
    __builtin_memset(&k->dst, 0, sizeof(k->dst));
    k->src.in6_u.u6_addr32[2] = V4_MAPPED;
    k->dst.in6_u.u6_addr32[2] = V4_MAPPED;
    k->src.in6_u.u6_addr32[3] = h.v4.saddr;
    k->dst.in6_u.u6_addr32[3] = h.v4.daddr;
    k->proto = h.v4.protocol;
    *later = (h.v4.frag_off & bpf_htons(IP_OFFSET)) != 0;
    return off + h.v4.ihl * 4;
  }
  if (h.v4.version != 6 || bpf_skb_load_bytes_relative(skb, off, &h.v6, sizeof(h.v6), BPF_HDR_START_NET)) return 0;
  k->src = h.v6.saddr;
  k->dst = h.v6.daddr;
  k->proto = h.v6.nexthdr;
  *later = 0;
  return off + sizeof(h.v6);
}

// record_drop puts a dropped packet into netdp_drops: as the pod sent it, or, on
// the ingress, the packet inside the tunnel. After a failed rewrite (C_IN_ERR,
// C_OUT_ERR) it is what the rewrite had left. The verdict does not depend on
// what happens here (verdict).
// A global function: the verifier checks it on its own, once.
__noinline int record_drop(struct __sk_buff *skb, __u32 reason) {
  struct drop_key k = {.ifindex = skb->ifindex, .reason = reason};
  struct tcphdr t = {};
  int later = 0;
  __u32 l4 = 0;
  if (skb->protocol == bpf_htons(ETH_P_IP) || skb->protocol == bpf_htons(ETH_P_IPV6))
    l4 = drop_addrs(skb, 0, &k, &later);
  if (l4 && !later && (reason == C_IN_ERR || reason == C_XPEER_IN_DENIED) &&
      (k.proto == IPPROTO_IPIP || k.proto == IPPROTO_IPV6)) {
    __u32 inner = drop_addrs(skb, l4, &k, &later);
    if (inner) l4 = inner;
  }
  if (l4 && !later) {
    // Zeros where the packet ends too early.
    if (k.proto == IPPROTO_TCP)
      bpf_skb_load_bytes_relative(skb, l4, &t, sizeof(t), BPF_HDR_START_NET);
    else if (k.proto == IPPROTO_UDP)
      bpf_skb_load_bytes_relative(skb, l4, &t, sizeof(struct l4_ports), BPF_HDR_START_NET);
  }
  k.dport = t.dest;
  __u64 now = bpf_ktime_get_coarse_ns();
  __u8 flags = ((__u8 *)&t)[13];

  struct drop_val *v = bpf_map_lookup_elem(&netdp_drops, &k);
  if (v) {
    __sync_fetch_and_add(&v->packets, 1);
    v->last = now;
    v->sport = t.source;
    v->tcp_flags = flags;
    return 0;
  }
  __u32 none = 0;
  __u32 *n = bpf_map_lookup_elem(&netdp_drops_n, &k.ifindex);
  if (!n) {
    bpf_map_update_elem(&netdp_drops_n, &k.ifindex, &none, BPF_NOEXIST);
    n = bpf_map_lookup_elem(&netdp_drops_n, &k.ifindex);
  }
  struct drop_val nv = {.first = now, .last = now, .packets = 1, .sport = t.source, .tcp_flags = flags};
  if (!n || *n >= DROPS_PER_IF || bpf_map_update_elem(&netdp_drops, &k, &nv, BPF_NOEXIST)) {
    count(C_DROP_UNRECORDED);
    return 0;
  }
  __sync_fetch_and_add(n, 1);
  return 0;
}

// verdict is where every program ends: ret is its verdict, or DROP(reason), which
// is counted, recorded and dropped. Only here, and not where the packet is
// dropped, because those paths leave record_drop no stack (a program and what it
// calls share 512 bytes).
static __always_inline int verdict(struct __sk_buff *skb, int ret) {
  if (ret < DROP_BASE) return ret;
  count(ret - DROP_BASE);
  record_drop(skb, ret - DROP_BASE);
  return TC_ACT_SHOT;
}

static __always_inline struct config *get_config(void) {
  __u32 zero = 0;
  return bpf_map_lookup_elem(&netdp_config, &zero);
}

// Offsets within an Ethernet + option-less IPv4 + TCP/UDP frame.
#define ETH_OFF_DST 0
#define ETH_OFF_SRC ETH_ALEN
#define IP_OFF (sizeof(struct ethhdr))
#define IP_OFF_CSUM (IP_OFF + __builtin_offsetof(struct iphdr, check))
#define IP_OFF_SADDR (IP_OFF + __builtin_offsetof(struct iphdr, saddr))
#define IP_OFF_DADDR (IP_OFF + __builtin_offsetof(struct iphdr, daddr))
#define L4_OFF (IP_OFF + sizeof(struct iphdr))
#define TCP_OFF_CSUM (L4_OFF + __builtin_offsetof(struct tcphdr, check))
#define UDP_OFF_CSUM (L4_OFF + __builtin_offsetof(struct udphdr, check))

// How to fix the L4 checksum after rewriting one IPv4 address of the
// pseudo-header, for the frame once it is Ethernet + IPv4 + L4.
struct l4_csum {
  __u32 off;
  __u64 flags;
};

// l4_header returns the ports of the TCP or UDP header at l4 (with the whole
// header, not just the ports, inside the packet) and its checksum fix-up, or
// NULL for any other protocol or a truncated header.
static __always_inline struct l4_ports *l4_header(void *l4, void *data_end, __u8 proto, struct l4_csum *c) {
  if (proto == IPPROTO_TCP) {
    if (l4 + sizeof(struct tcphdr) > data_end) return NULL;
    c->off = TCP_OFF_CSUM;
    c->flags = BPF_F_PSEUDO_HDR | sizeof(__u32);
    return l4;
  }
  if (proto == IPPROTO_UDP) {
    if (l4 + sizeof(struct udphdr) > data_end) return NULL;
    c->off = UDP_OFF_CSUM;
    c->flags = BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 | sizeof(__u32);
    return l4;
  }
  return NULL;
}

static __always_inline int plain_ipv4(struct iphdr *ip) {
  return ip->version == 4 && ip->ihl == 5 && (ip->frag_off & bpf_htons(IP_MF | IP_OFFSET)) == 0;
}

// linear says whether the first n bytes, a constant, are in place (readable up to
// data_end). A variable n is refused by the verifier without CAP_PERFMON.
#define linear(skb, n) ((void *)(long)(skb)->data + (n) <= (void *)(long)(skb)->data_end)

// pull_headers makes the headers up to TCP's behind the last IPv4 header, which ends at
// ip_end (a constant), readable in place, or those a shorter packet has room for. A
// driver may leave any part of them in page fragments, behind data_end, where a check
// against data_end takes the packet for a short one. Every packet pointer read before
// is invalid afterwards. A packet that has them in place, the usual case, is left alone:
// the helper would copy a cloned one (a capture on the node). Returns 0, or negative
// when they could not be pulled (no memory).
static __always_inline long pull_headers(struct __sk_buff *skb, const __u32 ip_end) {
  const __u32 tcp = ip_end + sizeof(struct tcphdr), udp = ip_end + sizeof(struct udphdr);
  __u32 len = skb->len;
  if (linear(skb, tcp)) return 0;
  if (len < tcp && linear(skb, udp)) return 0;  // no room for TCP
  if (len < udp && linear(skb, ip_end)) return 0;
  return bpf_skb_pull_data(skb, len < tcp ? len : tcp);
}

// opaque64 makes the compiler forget what it knows of x's value.
#define opaque64(x) asm volatile("" : "+r"(x))

#define L4_OFF_SPORT L4_OFF
#define L4_OFF_DPORT (L4_OFF + sizeof(__u16))

// The l4_csum flags for rewriting a port (not part of the pseudo-header).
static __always_inline __u64 port_csum_flags(struct l4_csum *c) {
  return (c->flags & BPF_F_MARK_MANGLED_0) | sizeof(__u16);
}

// flow_timeout is how long a flow or egress session of proto stays valid after
// the last packet that refreshes it (0 without netdp_flow_cfg: fail closed).
static __always_inline __u64 flow_timeout(__u8 proto) {
  __u32 zero = 0;
  struct flow_cfg *fc = bpf_map_lookup_elem(&netdp_flow_cfg, &zero);
  if (!fc) return 0;
  // Both loads, then a choice between scalars: choosing between the two field
  // addresses compiles to pointer arithmetic on a map value from two paths,
  // which the verifier refuses without CAP_PERFMON (seen on 6.12 and 7.3).
  // opaque64 keeps the compiler from sinking the loads back into the choice.
  __u64 tcp = fc->tcp_timeout_ns, udp = fc->udp_timeout_ns;
  opaque64(tcp);
  opaque64(udp);
  return proto == IPPROTO_TCP ? tcp : udp;
}

// Signed: a stamp written on another CPU a moment "after" now is fresh.
static __always_inline int fresh(__u64 seen, __u64 now, __u64 timeout) {
  return (__s64)(now - seen) < (__s64)timeout;
}

// live_entry returns the entry of the flow fk (of proto) that lets a reply through, or NULL
// when there is none: the one in flows, or, for a TCP handshake in progress (the
// SYN-ACK, or TCP Fast Open data before the client's ACK), the one in half_open.
// An expired entry counts as absent. It stays in its table until the LRU needs
// the room, and a client that comes back on the same source port writes only
// half_open with its SYN: the old entry must not hide the new one. Each table's
// value starts with the time the client was last seen.
// Test the result for NULL right where it is returned, with no helper call in
// between, and leave on NULL: when the compiler keeps the NULL in a register and
// tests it later, kernels before 6.17 refuse the use after the test from a loader
// without CAP_PERFMON (they also verify the path where the test goes wrong).
static __always_inline void *live_entry(void *flows, void *half_open, void *fk, __u8 proto) {
  __u64 now = bpf_ktime_get_coarse_ns();
  __u64 timeout = flow_timeout(proto);
  __u64 *seen = bpf_map_lookup_elem(flows, fk);
  if (seen && fresh(*seen, now, timeout)) return seen;
  if (proto != IPPROTO_TCP) return NULL;
  seen = bpf_map_lookup_elem(half_open, fk);
  if (seen && fresh(*seen, now, timeout)) return seen;
  return NULL;
}

static __always_inline void *live_flow(void *flows, void *half_open, struct flow_key *fk) {
  return live_entry(flows, half_open, fk, fk->proto);
}

// record_flow records the VIP flow fk so the pod may answer this client: in
// half_open for a pure SYN, else in flows. An existing entry is refreshed in
// place, and only once per FLOW_REFRESH_NS, so a busy flow does not write the
// map on every packet.
static __always_inline void record_flow(void *flows, void *half_open, void *fk, int pure_syn) {
  __u64 now = bpf_ktime_get_coarse_ns();
  __u64 *seen;
  if (pure_syn) {
    seen = bpf_map_lookup_elem(half_open, fk);
    if (!seen)
      bpf_map_update_elem(half_open, fk, &now, BPF_ANY);
    else if (now - *seen > FLOW_REFRESH_NS)
      *seen = now;
  } else {
    seen = bpf_map_lookup_elem(flows, fk);
    if (!seen)
      bpf_map_update_elem(flows, fk, &now, BPF_ANY);
    else if (now - *seen > FLOW_REFRESH_NS)
      *seen = now;
  }
}

// What the values of the peer tables start with: when the dialler last sent,
// and where from (its host veth in struct peer_flow, its node in struct
// xpeer_flow).
struct peer_flow_head {
  __u64 seen;
  __u32 from;
};

_Static_assert(__builtin_offsetof(struct peer_flow, seen) == __builtin_offsetof(struct peer_flow_head, seen) &&
                   __builtin_offsetof(struct peer_flow, ifindex) == __builtin_offsetof(struct peer_flow_head, from),
               "live_peer_flow reads the start of peer_flow");
_Static_assert(__builtin_offsetof(struct xpeer_flow, seen) == __builtin_offsetof(struct peer_flow_head, seen) &&
                   __builtin_offsetof(struct xpeer_flow, node_ip) == __builtin_offsetof(struct peer_flow_head, from),
               "live_peer_flow reads the start of xpeer_flow");

// live_peer_flow is live_entry for the peer tables, whose entries are valid only
// while the dialler is where it sent from: at, the veth or node that has its pod
// IP now. An entry from elsewhere is of an earlier pod with that IP and counts
// as absent, like an expired one: the new pod's SYN writes only half_open, and
// the old entry must not hide that. Test the result for NULL as for live_entry;
// at is 64-bit so that its spill stays 64-bit (see egress_snat).
static __always_inline void *live_peer_flow(void *flows, void *half_open, struct flow_key *fk, __u64 at) {
  __u64 now = bpf_ktime_get_coarse_ns();
  __u64 timeout = flow_timeout(fk->proto);
  struct peer_flow_head *f = bpf_map_lookup_elem(flows, fk);
  if (f && f->from == (__u32)at && fresh(f->seen, now, timeout)) return f;
  if (fk->proto != IPPROTO_TCP) return NULL;
  f = bpf_map_lookup_elem(half_open, fk);
  if (f && f->from == (__u32)at && fresh(f->seen, now, timeout)) return f;
  return NULL;
}

// session_timeout is how long the session v of proto stays valid after the
// pod's last packet, by its state. Every candidate is loaded, then one is
// chosen among scalars (see flow_timeout).
static __always_inline __u64 session_timeout(struct snat_val *v, __u8 proto, struct snat_cfg *sc) {
  __u64 established = flow_timeout(proto);
  __u64 tcp_transitory = sc->tcp_transitory_ns, udp_unreplied = sc->udp_unreplied_ns;
  opaque64(tcp_transitory);
  opaque64(udp_unreplied);
  __u8 state = v->state;
  if (proto == IPPROTO_TCP) return state == SNAT_REPLIED ? established : tcp_transitory;
  return state == SNAT_REPLIED ? established : udp_unreplied;
}

// What egress_allowed finds.
#define EGRESS_DENIED 0
#define EGRESS_ALLOWED 1
#define EGRESS_EXPIRED 2  // learned from DNS, its TTL passed: only a session that exists goes on

// server_trusted reports whether the agent that keeps the maps now trusts the DNS
// server for the pod (dns_cfg.marked). mark: EGRESS_ALLOW_TRUSTED, or
// EGRESS_ALLOW_TRUSTED6 for its AAAA records, which every agent that knows them sets.
static __always_inline int server_trusted(__u32 pod_ip, __u32 server_ip, __u8 mark) {
  __u32 zero = 0;
  struct dns_cfg *cfg = bpf_map_lookup_elem(&netdp_dns_cfg, &zero);
  if (!cfg) return 0;
  if (!cfg->marked && mark == EGRESS_ALLOW_TRUSTED) return 1;
  struct egress_allow_key k = {
      .prefixlen = EGRESS_ALLOW_FIXED_BITS + 32, .pod_ip = pod_ip, .proto = IPPROTO_UDP, .port = bpf_htons(53), .dst = server_ip};
  __u8 *b = bpf_map_lookup_elem(&netdp_egress_allow, &k);
  return b && (*b & mark);
}

// learned_state is what a learned entry (NULL: none) allows now.
static __always_inline int learned_state(struct learned *l, __u32 pod_ip, __u8 mark, __u64 now) {
  if (!l || !server_trusted(pod_ip, l->server_ip, mark)) return EGRESS_DENIED;
  return (__s64)(l->expires - now) > 0 ? EGRESS_ALLOWED : EGRESS_EXPIRED;
}

// learned_allowed looks for an address learned from DNS: for this port, then
// for every port.
static __always_inline int learned_allowed(__u32 pod_ip, __u8 proto, __u16 port, __u32 dst) {
  struct learned_key k = {.pod_ip = pod_ip, .dst = dst, .port = port, .proto = proto};
  __u64 now = bpf_ktime_get_coarse_ns();
  int found = learned_state(bpf_map_lookup_elem(&netdp_egress_learned, &k), pod_ip, EGRESS_ALLOW_TRUSTED, now);
  if (found == EGRESS_ALLOWED) return found;
  k.port = 0;
  int every = learned_state(bpf_map_lookup_elem(&netdp_egress_learned, &k), pod_ip, EGRESS_ALLOW_TRUSTED, now);
  return every != EGRESS_DENIED ? every : found;
}

// egress_allowed decides whether the pod may send proto to dst:port (network
// order) through the egress SNAT (EGRESS_*; 0 = no). Never to the node itself, another pod of the
// node or an l4lb front: those are reached by other paths (local_ports, the
// VIP), and the SNAT would hand them a packet from the node's own address.
static __always_inline int egress_allowed(__u32 pod_ip, __u8 proto, __u16 port, __u32 dst) {
  if (bpf_map_lookup_elem(&netdp_local_addrs, &dst)) return 0;
  if (bpf_map_lookup_elem(&netdp_pod_veth, &dst)) return 0;
  if (bpf_map_lookup_elem(&netdp_lb_srcs, &dst)) return 0;
  struct egress_allow_key ak = {
      .prefixlen = EGRESS_ALLOW_FIXED_BITS + 32, .pod_ip = pod_ip, .proto = proto, .port = port, .dst = dst};
  int bits = -1;
  __u8 *b = bpf_map_lookup_elem(&netdp_egress_allow, &ak);
  if (b) bits = *b & ~EGRESS_ALLOW_MARKS;
  ak.port = 0;
  b = bpf_map_lookup_elem(&netdp_egress_allow, &ak);
  if (b && (int)*b > bits) bits = *b;  // never marked: the mark is on port 53
  // The longest except range decides (the agent marks a range inside a hard
  // one hard too).
  struct egress_except_key ek = {.prefixlen = 32, .dst = dst};
  struct egress_except *ex = bpf_map_lookup_elem(&netdp_egress_except, &ek);
  if (bits >= 0 && !(ex && (ex->hard || (int)ex->bits > bits))) return EGRESS_ALLOWED;
  // An address learned from DNS opens no except range, whatever its kind: who
  // runs the name chooses the address.
  if (ex) return EGRESS_DENIED;
  return learned_allowed(pod_ip, proto, port, dst);
}

// egress_lapsed reports whether the declarations are too old for what the pod's
// allow (netdp_egress_max_age).
static __always_inline int egress_lapsed(__u32 pod_ip) {
  __u64 *max_age = bpf_map_lookup_elem(&netdp_egress_max_age, &pod_ip);
  if (!max_age) return 0;
  __u64 limit = *max_age;
  __u32 zero = 0;
  __u64 *confirmed = bpf_map_lookup_elem(&netdp_confirmed, &zero);
  if (!confirmed) return 1;
  __u64 at = *confirmed;
  // Unsigned: a time in the future counts as too old.
  return at == 0 || bpf_ktime_get_boot_ns() - at >= limit;
}

// snat_over reports whether the session v (NULL: gone) no longer needs the
// SNAT port that it had.
static __always_inline int snat_over(struct snat_val *v, struct snat_rev_key *rk, struct snat_cfg *sc, __u64 now) {
  return !v || v->snat_port != rk->snat_port || !fresh(v->seen, now, session_timeout(v, rk->proto, sc));
}

// snat_take gives the reservation rk, which is another session's, to rv if that session is
// over, and returns 1 then. See snat_alloc for when it may.
//
// Of the CPUs that take one over, the one that sets its ifindex to 0 has it. The session
// may begin again, or be recorded, at that very moment. So who takes a reservation looks
// at its session after that, and who writes a session looks at its reservation after that
// (egress_snat): one of the two sees the other, as both write with an atomic operation
// that fetches, which is a full barrier. The reservation is rewritten in place: were it
// replaced, the kernel could use the old element for another one while a CPU still
// looks at it. The agent's sweep deletes some: the second lookup leaves only the moment
// between it and the writes.
//
// Not inlined: its stack frame is needed only here.
static __noinline int snat_take(struct snat_rev_key *rk, struct snat_rev *rv, __u64 now) {
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  struct snat_rev *old = bpf_map_lookup_elem(&netdp_snat_rev, rk);
  if (!sc || !old) return 0;
  __u32 veth = old->ifindex;
  if (!veth) return 0;  // another CPU is taking it
  struct snat_key ok = {.pod_ip = old->pod_ip,
                        .remote_ip = rk->remote_ip,
                        .pod_port = old->pod_port,
                        .remote_port = rk->remote_port,
                        .proto = rk->proto};
  struct snat_val *ov = bpf_map_lookup_elem(&netdp_snat, &ok);
  if (!ov || !snat_over(ov, rk, sc, now)) return 0;
  if (__sync_val_compare_and_swap(&old->ifindex, veth, 0) != veth) return 0;
  struct snat_rev *mine = bpf_map_lookup_elem(&netdp_snat_rev, rk);
  if (mine && !mine->ifindex && mine->pod_ip == ok.pod_ip && mine->pod_port == ok.pod_port) {
    ov = bpf_map_lookup_elem(&netdp_snat, &ok);
    if (snat_over(ov, rk, sc, now)) {
      mine->pod_ip = rv->pod_ip;
      mine->pod_port = rv->pod_port;
      __builtin_memcpy(mine->pod_mac, rv->pod_mac, ETH_ALEN);
      __builtin_memcpy(mine->host_mac, rv->host_mac, ETH_ALEN);
      __sync_lock_test_and_set(&mine->ifindex, rv->ifindex);  // last: until then it is nobody's
      return 1;
    }
  }
  __sync_val_compare_and_swap(&old->ifindex, 0, veth);  // give it back
  return 0;
}

// snat_alloc reserves a SNAT port for a new session in netdp_snat_rev: rk is the
// reply's key without the port (snat_port is set on success), rv the session.
// A port already reserved for the same remote endpoint is taken over only when
// its session is still in netdp_snat but moved to another port or expired. A
// reservation with no session at all is left to the agent's sweep: it may be
// one that another CPU has just made and not yet recorded in netdp_snat.
//
// TCP takes the pod's own ports first, which leaves the most for a pod that needs more.
// UDP takes the shared ones first: they are more, so the port is harder to guess, and for
// a DNS query it is part of what keeps a forged answer out (RFC 5452).
static __always_inline int snat_alloc(struct snat_rev_key *rk, struct snat_rev *rv, struct snat_cfg *sc, __u64 now) {
  __u32 pod_ip = rv->pod_ip;
  __u64 lo = sc->port_lo, n = (__u64)sc->port_hi + 1 - lo, lo2 = 0, n2 = 0;
  if (lo == 0 || sc->port_hi < lo) return -1;
  struct snat_ports *p = bpf_map_lookup_elem(&netdp_snat_ports, &pod_ip);
  if (p) {
    // Every candidate is loaded, then one is chosen among scalars (see flow_timeout).
    __u64 own_lo = p->own_lo, own_n = p->own_n, shared_lo = p->shared_lo, shared_n = p->shared_n;
    opaque64(own_lo);
    opaque64(own_n);
    opaque64(shared_lo);
    opaque64(shared_n);
    int udp = rk->proto == IPPROTO_UDP;
    lo = udp ? shared_lo : own_lo;
    n = udp ? shared_n : own_n;
    lo2 = udp ? own_lo : shared_lo;
    n2 = udp ? own_n : shared_n;
  }
  // Spilled across the helpers: keep them 64-bit (see egress_snat).
  opaque64(lo);
  opaque64(n);
  opaque64(lo2);
  opaque64(n2);
  __u32 start = bpf_get_prandom_u32();
  // Unrolled: as a loop, the 6.12 verifier cannot see the counter bound once
  // the compiler folds it into the port arithmetic ("infinite loop detected").
#pragma unroll
  for (int i = 0; i < 2 * SNAT_TRIES; i++) {
    __u32 range = i < SNAT_TRIES ? n : n2;
    if (!range) continue;
    rk->snat_port = bpf_htons((__u16)((i < SNAT_TRIES ? lo : lo2) + (start + i) % range));
    if (bpf_map_update_elem(&netdp_snat_rev, rk, rv, BPF_NOEXIST) == 0) return 0;
    if (snat_take(rk, rv, now)) return 0;
  }
  return -1;
}

#define SNAT_BEING_TAKEN 2

// snat_reserved reports whether the reservation rk is the one of this pod's port: 1 yes, 0
// no, SNAT_BEING_TAKEN while another CPU decides whether the port goes to another pod
// (snat_take). Not inlined: the tests change the reservation when it returns
// (snat_race_test.go).
static __noinline int snat_reserved(struct snat_rev_key *rk, __u32 pod_ip, __u16 pod_port, __u32 ifindex) {
  struct snat_rev *rv = bpf_map_lookup_elem(&netdp_snat_rev, rk);
  if (!rv || rv->pod_ip != pod_ip || rv->pod_port != pod_port) return 0;
  __u32 veth = *(volatile __u32 *)&rv->ifindex;
  if (!veth) return SNAT_BEING_TAKEN;
  return veth == ifindex;
}

// snat_rev_read copies the reservation rv and returns 1, or 0 while another CPU gives it to
// another pod (snat_take, which writes in place): check the copy and use the copy.
// snat_take changes the other fields only while ifindex is 0, so with the same ifindex
// before and after they are of one pod. An element that the agent's sweep freed and the
// kernel used again may still be mixed: the checks of the session are for that. (x86 keeps
// the order of loads; the asm keeps the compiler's.)
static __always_inline int snat_rev_read(struct snat_rev *to, struct snat_rev *rv) {
  __u32 ifindex = *(volatile __u32 *)&rv->ifindex;
  asm volatile("" ::: "memory");
  *to = *rv;
  asm volatile("" ::: "memory");
  to->ifindex = ifindex;
  return ifindex && *(volatile __u32 *)&rv->ifindex == ifindex;
}

// How much earlier a session that is not refreshed ends for its pod than for who wants its
// port (snat_take). A session is refreshed by a write that the other CPU sees; without one
// the two must not both use the port at the moment it expires.
#define SNAT_LAST_NS (100ULL * 1000 * 1000)

#define SNAT_NO_ROOM 0
#define SNAT_ROOM_OWN 1
#define SNAT_ROOM_SHARED 2

// snat_room says where in netdp_snat a new session of the pod has room.
static __noinline int snat_room(__u32 pod_ip) {
  struct snat_limit *l = bpf_map_lookup_elem(&netdp_snat_limit, &pod_ip);
  if (!l || (__s64)(l->valid - bpf_ktime_get_coarse_ns()) <= 0) return SNAT_ROOM_OWN;
  __u64 own = l->own;
  __u64 *opened = bpf_map_lookup_elem(&netdp_snat_opened, &pod_ip);
  if (!opened || *opened < own) return SNAT_ROOM_OWN;
  __u32 i = SNAT_SHARED_OPENED;
  __u64 *shared = bpf_map_lookup_elem(&netdp_snat_shared, &i);
  i = SNAT_SHARED_MOST;
  __u64 *shared_most = bpf_map_lookup_elem(&netdp_snat_shared, &i);
  if (!shared || !shared_most) return SNAT_NO_ROOM;
  // What the pod took of the shared part since the sweep stays below what is left of
  // it. So one pod alone gets half, and two at once a third each.
  __u64 taken = *opened - own;
  if (*shared + taken >= *shared_most) return SNAT_NO_ROOM;
  return SNAT_ROOM_SHARED;
}

// snat_opened counts a session that netdp_snat now holds in addition. Only then:
// what a pod is refused must not use up the room of the others.
static __noinline int snat_opened(__u32 pod_ip, int room) {
  __u64 *opened = bpf_map_lookup_elem(&netdp_snat_opened, &pod_ip);
  if (opened) __sync_fetch_and_add(opened, 1);
  if (room != SNAT_ROOM_SHARED) return 0;
  __u32 i = SNAT_SHARED_OPENED;
  opened = bpf_map_lookup_elem(&netdp_snat_shared, &i);
  if (opened) __sync_fetch_and_add(opened, 1);
  return 0;
}

// What session_port is told of the packet.
#define SESSION_SYN 1      // a pure TCP SYN
#define SESSION_CLOSING 2  // a FIN or RST
#define SESSION_EXPIRED 4  // egress_allowed said EGRESS_EXPIRED

// In what session_port returns: the lower 16 bits are the port. Without it, a verdict.
#define SESSION_PORT 0x10000

// session_port returns the SNAT port (network order) of the egress session fk, for a
// packet of the pod that its declaration allows; how is SESSION_*. A pure TCP SYN or any
// UDP opens a session if there is none. snat_ip is the address it leaves from. Both
// addresses may stand for IPv6 ones (see "egress over IPv6").
static __noinline int session_port(struct __sk_buff *skb, struct snat_key *fk, __u32 snat_ip, __u32 how) {
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  if (!sc) return DROP(C_OUT_DENIED);
  __u32 pod_ip = fk->pod_ip;
  __u16 pod_port = fk->pod_port;
  __u8 proto = fk->proto;
  int pure_syn = (how & SESSION_SYN) != 0, closing = (how & SESSION_CLOSING) != 0;
  int expired = (how & SESSION_EXPIRED) != 0;
  __u64 now = bpf_ktime_get_coarse_ns();
  struct snat_rev_key rk = {
      .remote_ip = fk->remote_ip, .snat_ip = snat_ip, .remote_port = fk->remote_port, .proto = proto};
  __u16 snat_port = 0;  // network order; never 0 once chosen (port_lo >= 1)
  // The entry of a new session. When it replaces one that is over, it has that
  // one's port, if the reservation is still its own, else moved is set.
  struct snat_val nv = {.seen = now, .state = SNAT_NEW, .created = now >> SNAT_TICK_SHIFT};
  if (!nv.created) nv.created = 1;
  struct snat_val *fv = bpf_map_lookup_elem(&netdp_snat, fk);
  // Past its TTL, a learned address keeps the sessions it has, but a SYN on the
  // 4-tuple of one that was answered or closed is a new connection.
  int reopen = expired && pure_syn;
  if (fv) {
    // Past the TTL, a session nobody has answered runs out: refreshed, it would be a
    // new connection held in reserve.
    int ends = expired && fv->state == SNAT_NEW;
    int live = fresh(fv->seen, ends ? now + SNAT_LAST_NS : now, session_timeout(fv, proto, sc)) &&
               !(reopen && fv->state != SNAT_NEW);
    nv.moved = 1;
    nv.created = fv->created;
    rk.snat_port = fv->snat_port;
    // The port is still this session's (a taken-over reservation, or a pod
    // made again on another veth, gets a new session).
    int ours = snat_reserved(&rk, pod_ip, pod_port, skb->ifindex);
    // Moved to another port now, the session would look over to the CPU that takes this
    // one, while a third may have begun it again on this one and not have sent yet.
    if (ours == SNAT_BEING_TAKEN) return DROP(C_OUT_EGRESS_FULL);
    if (ours && !live) {
      nv.snat_port = fv->snat_port;
      nv.moved = fv->moved;
    }
    if (ours && live) {
      snat_port = fv->snat_port;
      // One seen within FLOW_REFRESH_NS is far from its end: every timeout is much longer.
      if (now - fv->seen > FLOW_REFRESH_NS && !ends) {
        __sync_lock_test_and_set(&fv->seen, now);
        // It may have expired for another CPU, which takes the port (snat_take).
        if (snat_reserved(&rk, pod_ip, pod_port, skb->ifindex) != 1) return DROP(C_OUT_EGRESS_FULL);
      }
      // A pure SYN on a closing session is a new connection on the same
      // 4-tuple: it waits for its own reply again.
      if (pure_syn && fv->state == SNAT_CLOSING) fv->state = SNAT_NEW;
      if (closing && fv->state != SNAT_CLOSING) fv->state = SNAT_CLOSING;
    }
  }
  if (!snat_port) {
    // TCP opens a session only with the handshake's first segment: a stray
    // segment (after its session expired) reserves no port.
    if (proto == IPPROTO_TCP && !pure_syn) return DROP(C_OUT_DENIED);
    if (expired) {
      return DROP(C_OUT_EGRESS_EXPIRED);
    }
    if (bpf_map_lookup_elem(&netdp_snat_over, &pod_ip)) {
      return DROP(C_OUT_EGRESS_FULL);
    }
    int replaces = nv.snat_port || nv.moved;
    // One that replaces another takes no more of the table.
    int room = SNAT_ROOM_OWN;
    if (!replaces && !(room = snat_room(pod_ip))) return DROP(C_OUT_EGRESS_FULL);
    if (nv.snat_port) {
      // An expired session that begins again: on its own port, so that the
      // record of it, which this replaces, stays true.
      snat_port = nv.snat_port;
    } else {
      struct ethhdr eth;
      if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth))) return DROP(C_OUT_ERR);
      struct snat_rev rv = {.pod_ip = pod_ip, .ifindex = skb->ifindex, .pod_port = pod_port};
      __builtin_memcpy(rv.pod_mac, eth.h_source, ETH_ALEN);
      __builtin_memcpy(rv.host_mac, eth.h_dest, ETH_ALEN);
      if (snat_alloc(&rk, &rv, sc, now)) {
        return DROP(C_OUT_EGRESS_FULL);
      }
      snat_port = nv.snat_port = rk.snat_port;
    }
    if (bpf_map_update_elem(&netdp_snat, fk, &nv, replaces ? BPF_ANY : BPF_NOEXIST)) {
      // Give the port back.
      if (snat_reserved(&rk, pod_ip, pod_port, skb->ifindex) == 1) bpf_map_delete_elem(&netdp_snat_rev, &rk);
      if (replaces) return DROP(C_OUT_EGRESS_FULL);
    } else if (!replaces) {
      snat_opened(pod_ip, room);
    }
    // Another CPU may have begun the same session, whose port this packet takes too: a
    // second port would be in no record. None: netdp_snat is full.
    fv = bpf_map_lookup_elem(&netdp_snat, fk);
    if (!fv) return DROP(C_OUT_EGRESS_FULL);
    snat_port = rk.snat_port = fv->snat_port;
    // Another CPU may have taken the port since this one looked (snat_take). The packet
    // is dropped then, and the pod's next one gets another port.
    __sync_lock_test_and_set(&fv->seen, now);
    if (snat_reserved(&rk, pod_ip, pod_port, skb->ifindex) != 1) return DROP(C_OUT_EGRESS_FULL);
  }
  return SESSION_PORT | snat_port;
}

// egress_snat lets a pod's own TCP/UDP packet out when its egress declaration
// allows the destination: SNAT pod IP:port -> node IP:port of the session
// (session_port), out of the bound NIC. It gets the
// packets for which egress_ipv4, which checked their source, returned OWN_OUTBOUND.
// netdp_egress calls the two one after the other, not one from the other, and
// this reads the headers again: together they do not fit the stack.
static __noinline int egress_snat(struct __sk_buff *skb) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  struct ethhdr *eth = data;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end || !plain_ipv4(ip)) goto deny;
  __u8 proto = ip->protocol;
  struct l4_csum l4csum;
  struct l4_csum *l4c = &l4csum;
  struct l4_ports *l4 = l4_header(ip + 1, data_end, proto, l4c);
  if (!l4) goto deny;
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  struct config *cfg = get_config();
  if (!sc || sc->snat_ip == 0 || !cfg || cfg->nic_ifindex == 0) goto deny;
  __u32 pod_ip = ip->saddr, dst = ip->daddr;
  __u16 pod_port = l4->source, dport = l4->dest;
  int allowed = egress_allowed(pod_ip, proto, dport, dst);
  if (allowed == EGRESS_DENIED) goto deny;
  if (egress_lapsed(pod_ip)) return DROP(C_OUT_EGRESS_LAPSED);
  __u32 how = allowed == EGRESS_EXPIRED ? SESSION_EXPIRED : 0;
  if (proto == IPPROTO_TCP) {
    // Checked again where the flags are read (see the local_out path).
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    if (th->syn && !th->ack) how |= SESSION_SYN;
    if (th->fin || th->rst) how |= SESSION_CLOSING;
  }
  __u32 snat_ip = sc->snat_ip;
  // Kept across helper calls, so spilled: the compiler reuses stack slots, and
  // a 32-bit spill over a slot that held a pointer is refused without
  // CAP_PERFMON ("attempt to corrupt spilled pointer on stack", seen on 6.12).
  // opaque64 hides that the upper bits are zero, so the spill stays 64-bit.
  __u64 nic = cfg->nic_ifindex;
  opaque64(nic);
  struct snat_key fk = {.pod_ip = pod_ip, .remote_ip = dst, .pod_port = pod_port, .remote_port = dport, .proto = proto};
  int session = session_port(skb, &fk, snat_ip, how);
  if (!(session & SESSION_PORT)) return session;
  __u16 snat_port = session;

  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, pod_ip, snat_ip, sizeof(snat_ip))) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, pod_ip, snat_ip, l4c->flags)) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, pod_port, snat_port, port_csum_flags(l4c))) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_SADDR, &snat_ip, sizeof(snat_ip), 0)) goto err;
  if (bpf_skb_store_bytes(skb, L4_OFF_SPORT, &snat_port, sizeof(snat_port), 0)) goto err;
  count(C_OUT_EGRESS);
  return bpf_redirect_neigh(nic, NULL, 0, 0);
err:
  return DROP(C_OUT_ERR);
deny:
  return DROP(C_OUT_DENIED);
}

// The DNS message layout (RFC 1035 section 4.1).
struct dns_head {
  __u16 id;
  __u8 flags1;  // QR, opcode, AA, TC, RD
  __u8 flags2;  // RA, Z, AD, CD, RCODE
  __u16 qdcount;
  __u16 ancount;
  __u16 nscount;
  __u16 arcount;
};

struct dns_rr {  // what follows a record's name
  __u16 type;
  __u16 class;
  __u32 ttl;
  __u16 rdlen;
} __attribute__((packed));

#define DNS_PORT bpf_htons(53)
#define DNS_FLAG_TC 0x02  // in dns_head.flags1
#define DNS_TYPE_A bpf_htons(1)
#define DNS_TYPE_AAAA bpf_htons(28)
#define DNS_CLASS_IN bpf_htons(1)
// How far the walks go. A question's name has at most 127 labels. Of those, the
// first 32 are looked at for a declared name, which has no more
// (workload.maxEgressNameLabels). One step of the answer walk is one record, or
// one label of a record name that is not compressed.
#define DNS_NAME_STEPS 128
#define DNS_LABELS 33  // the name itself, then what is below each label
#define DNS_ANSWER_STEPS 256

struct dns_ctx {
  struct __sk_buff *skb;
  struct dns_scratch *s;
};

// dns_name_end is a bpf_loop step over the question's name: it ends with q_end
// set after the root label, or 0 when the name is cut short or compressed.
static long dns_name_end(__u32 i, struct dns_ctx *c) {
  struct dns_scratch *s = c->s;
  __u32 off = s->off;
  __u8 len;
  if (off >= s->end || bpf_skb_load_bytes(c->skb, off, &len, sizeof(len))) return 1;
  if (len == 0) {
    s->q_end = off + 1;
    return 1;
  }
  if (len > 63) return 1;
  s->off = off + 1 + len;
  return 0;
}

// dns_lower turns the ASCII capitals in 8 bytes into small letters. The length
// bytes of a name in wire format are below 'A'.
static __always_inline __u64 dns_lower(__u64 w) {
  __u64 low = w & 0x7f7f7f7f7f7f7f7fULL;
  __u64 ge_a = low + 0x3f3f3f3f3f3f3f3fULL;  // bit 7 set: >= 'A'
  __u64 gt_z = low + 0x2525252525252525ULL;  // bit 7 set: > 'Z'
  return w | ((ge_a & ~gt_z & ~w & 0x8080808080808080ULL) >> 2);
}

// dns_match is a bpf_loop step that looks for a declared name in the question's
// name: the name itself, then as a wildcard what is left after each label. The
// first found is the most specific; its rules go to s->rules.
static long dns_match(__u32 i, struct dns_ctx *c) {
  struct dns_scratch *s = c->s;
  __u32 off = s->off;
  __u64 len = s->q_end - off;
  opaque64(len);
  if (len < 2 || len > 255) return 1;  // only the root is left
  __builtin_memset(s->key.name, 0, sizeof(s->key.name));
  if (bpf_skb_load_bytes(c->skb, off, s->key.name, len)) return 1;
#pragma unroll
  for (int w = 0; w < DNS_NAME_WORDS; w++) {
    s->key.name[w] = dns_lower(s->key.name[w]);
    asm volatile("" ::: "memory");  // one word at a time: all at once would not fit the stack
  }
  s->key.wildcard = i != 0;
  struct egress_name *n = bpf_map_lookup_elem(&netdp_egress_names, &s->key);
  if (n) {
    s->rules = *n;
    return 1;
  }
  s->off = off + 1 + *(__u8 *)s->key.name;
  return 0;
}

// learn_entry puts key into map (netdp_egress_learned or netdp_egress_learned6), which
// allows the pod an address until expires; counts is the map with how many each pod holds.
// An entry that is there already keeps the later of the two times.
static __always_inline void learn_entry(void *map, void *counts, void *key, struct dns_scratch *s, __u64 expires) {
  struct learned v = {.expires = expires, .owner = s->rules.owner, .server_ip = s->server_ip};
  struct learned *l = bpf_map_lookup_elem(map, key);
  if (l) {
    if ((__s64)(expires - l->expires) > 0) {
      l->owner = v.owner;
      l->server_ip = v.server_ip;
      l->expires = expires;
    }
    return;
  }
  __u32 pod = s->pod_ip, none = 0;
  __u32 *n = bpf_map_lookup_elem(counts, &pod);
  if (!n) {
    bpf_map_update_elem(counts, &pod, &none, BPF_NOEXIST);
    n = bpf_map_lookup_elem(counts, &pod);
  }
  // A pod that cannot be counted learns nothing.
  if (!n || *n >= s->pod_max || bpf_map_update_elem(map, key, &v, BPF_NOEXIST)) {
    count(C_DNS_FULL);
    return;
  }
  __sync_fetch_and_add(n, 1);
  count(C_DNS_LEARNED);
}

// answer_expires is until when the record that the walk is at allows its address.
static __always_inline __u64 answer_expires(struct dns_scratch *s) {
  __u64 life = s->ttl * 1000000000ULL;
  if (life < s->min_ttl_ns) life = s->min_ttl_ns;
  if (life > s->max_ttl_ns) life = s->max_ttl_ns;
  return s->now + life;
}

static __always_inline int same_ip6(struct in6_addr *a, struct in6_addr *b) {
  return a->in6_u.u6_addr32[0] == b->in6_u.u6_addr32[0] && a->in6_u.u6_addr32[1] == b->in6_u.u6_addr32[1] &&
         a->in6_u.u6_addr32[2] == b->in6_u.u6_addr32[2] && a->in6_u.u6_addr32[3] == b->in6_u.u6_addr32[3];
}

// own_ip6 reports whether the address is one of the node, or the VIP.
static __always_inline int own_ip6(struct in6_addr *a) {
  if (bpf_map_lookup_elem(&netdp_local_addrs6, a)) return 1;
  __u32 zero = 0;
  struct in6_addr *vip = bpf_map_lookup_elem(&netdp_vip6, &zero);
  return vip && same_ip6(vip, a);
}

// What dns_record finds.
#define DNS_RECORD_NONE 0     // nothing to learn: go on
#define DNS_RECORD_END 1      // the walk is over
#define DNS_RECORD_ADDRESS 2  // a record of the type asked for, with len bytes of data

// dns_record is one step over the answer section: past one label of a record's name, or
// past the rest of a record, whose data is then at data. An address is allowed for the
// lowest TTL seen up to it (s->ttl), so one at the end of a CNAME chain lasts no longer
// than the chain.
static __always_inline int dns_record(struct dns_ctx *c, __u16 len, __u32 *data) {
  struct dns_scratch *s = c->s;
  __u32 off = s->off;
  __u8 b;
  if (s->left == 0 || off >= s->end || bpf_skb_load_bytes(c->skb, off, &b, sizeof(b))) return DNS_RECORD_END;
  if (b != 0 && b < 64) {
    s->off = off + 1 + b;
    return DNS_RECORD_NONE;
  }
  if (b == 0)
    off += 1;
  else if (b >= 0xc0)
    off += 2;  // a pointer ends the name
  else
    return DNS_RECORD_END;
  struct dns_rr rr;
  if (bpf_skb_load_bytes(c->skb, off, &rr, sizeof(rr))) return DNS_RECORD_END;
  off += sizeof(rr);
  __u32 next = off + bpf_ntohs(rr.rdlen);
  if (next > s->end) return DNS_RECORD_END;
  __u32 ttl = bpf_ntohl(rr.ttl);
  if (ttl >> 31) ttl = 0;  // RFC 2181 section 8
  if (ttl < s->ttl) s->ttl = ttl;
  s->off = next;
  s->left--;
  if (rr.type != s->qtype || rr.class != DNS_CLASS_IN || rr.rdlen != bpf_htons(len)) return DNS_RECORD_NONE;
  *data = off;
  return DNS_RECORD_ADDRESS;
}

// dns_answer is a bpf_loop step over the answer to an A question, which learns the
// addresses in it.
static long dns_answer(__u32 i, struct dns_ctx *c) {
  struct dns_scratch *s = c->s;
  __u32 off, dst;
  int found = dns_record(c, sizeof(dst), &off);
  if (found != DNS_RECORD_ADDRESS) return found;
  if (bpf_skb_load_bytes(c->skb, off, &dst, sizeof(dst))) return 1;
  // egress_allowed refuses these on every packet; not learned either, so they
  // use up no quota.
  struct egress_except_key ek = {.prefixlen = 32, .dst = dst};
  if (bpf_map_lookup_elem(&netdp_egress_except, &ek) || bpf_map_lookup_elem(&netdp_local_addrs, &dst) ||
      bpf_map_lookup_elem(&netdp_pod_veth, &dst) || bpf_map_lookup_elem(&netdp_lb_srcs, &dst)) {
    count(C_DNS_REFUSED);
    return 0;
  }
  __u64 expires = answer_expires(s);
#pragma unroll
  for (int r = 0; r < DNS_RULES; r++) {
    if (r >= s->rules.n) break;
    struct learned_key k = {.pod_ip = s->pod_ip, .dst = dst, .port = s->rules.r[r].port, .proto = s->rules.r[r].proto};
    learn_entry(&netdp_egress_learned, &netdp_egress_learned_n, &k, s, expires);
  }
  return 0;
}

// dns_answer6 is dns_answer for an AAAA question. A step of its own rather than a function
// that dns_answer calls: a frame more would not fit the stack.
static long dns_answer6(__u32 i, struct dns_ctx *c) {
  struct dns_scratch *s = c->s;
  __u32 off;
  int found = dns_record(c, sizeof(struct in6_addr), &off);
  if (found != DNS_RECORD_ADDRESS) return found;
  if (bpf_skb_load_bytes(c->skb, off, &s->key6.dst, sizeof(s->key6.dst))) return 1;
  // As in dns_answer: what egress6_allowed refuses on every packet.
  struct egress_except6_key ek = {.prefixlen = 128, .dst = s->key6.dst};
  if (bpf_map_lookup_elem(&netdp_egress_except6, &ek) || own_ip6(&s->key6.dst)) {
    count(C_DNS_REFUSED);
    return 0;
  }
  __u64 expires = answer_expires(s);
  s->key6.pod_ip = s->pod_ip;
  s->key6.pad = 0;
#pragma unroll
  for (int r = 0; r < DNS_RULES; r++) {
    if (r >= s->rules.n) break;
    s->key6.port = s->rules.r[r].port;
    s->key6.proto = s->rules.r[r].proto;
    learn_entry(&netdp_egress_learned6, &netdp_egress_learned6_n, &s->key6, s, expires);
  }
  return 0;
}

// learns6 reports whether the pod could send to an IPv6 address: the node has a source for
// it, and the pod an address. If not, what the server's AAAA records say is not kept. The
// answer goes to the pod all the same: rewriting it would break a signed one (RFC 4035),
// and a program that sorts by RFC 6724 dials IPv4 first from the pod's unique local address.
static __always_inline int learns6(__u32 pod_ip, __u32 server_ip) {
  __u32 zero = 0;
  struct snat6_cfg *sc = bpf_map_lookup_elem(&netdp_snat6_cfg, &zero);
  return sc && sc->id != 0 && bpf_map_lookup_elem(&netdp_pod_ip6, &pod_ip) &&
         server_trusted(pod_ip, server_ip, EGRESS_ALLOW_TRUSTED6);
}

// dns_learn reads a DNS answer on its way to the pod (UDP from server_ip:53, on a
// session the pod opened) and, when the pod's declaration trusts the server and
// allows the name in the question, allows the pod the addresses in it. The
// packet itself is passed whatever is found here.
// The records' own names are not compared with the question's: the server is
// trusted to answer what it was asked, and the answer to an alias carries the
// names of the chain.
// TCP answers are not read. Few answers need TCP (docs/egress-by-name.md), and a
// segment cannot be read by itself: the pod sets the segment size, and so could have
// one begin inside a record that somebody else wrote to look like an answer. It would
// take the position in the stream, kept for each connection.
// The server is known by its address alone, so this relies on the network not to
// carry packets that forge it. Whoever can forge them may be helped by the pod,
// which holds as many sessions to the server as it likes, so that few ports are
// left to guess. The query's ID and name are not compared for that reason: the
// pod could tell them, too.
// Not inlined: dns_ctx holds pointers, and a caller's variable that reused its
// place on the stack would be refused without CAP_PERFMON (see the Makefile).
static __noinline void dns_learn(struct __sk_buff *skb, __u32 pod_ip, __u32 server_ip, __u32 ip_end) {
  struct egress_dns_key dk = {.pod_ip = pod_ip, .server_ip = server_ip};
  if (!bpf_map_lookup_elem(&netdp_egress_dns, &dk) || !server_trusted(pod_ip, server_ip, EGRESS_ALLOW_TRUSTED)) return;
  __u32 zero = 0;
  struct dns_cfg *cfg = bpf_map_lookup_elem(&netdp_dns_cfg, &zero);
  if (!cfg) return;
  struct dns_scratch *s = bpf_map_lookup_elem(&netdp_dns_scratch, &zero);
  if (!s) return;
  __u32 start = L4_OFF + sizeof(struct udphdr);
  struct dns_head h;
  if (bpf_skb_load_bytes(skb, start, &h, sizeof(h))) return;
  // A response to a standard query, without an error, with one question.
  if ((h.flags1 & 0xf8) != 0x80 || (h.flags2 & 0x0f) != 0 || h.qdcount != bpf_htons(1)) return;
  // A truncated one is counted below, often without any record.
  if (h.ancount == 0 && !(h.flags1 & DNS_FLAG_TC)) return;
  __u32 q = start + sizeof(h);
  s->now = bpf_ktime_get_coarse_ns();
  s->min_ttl_ns = cfg->min_ttl_ns;
  s->max_ttl_ns = cfg->max_ttl_ns;
  s->pod_max = cfg->pod_max;
  s->pod_ip = pod_ip;
  s->server_ip = server_ip;
  s->key.pod_ip = pod_ip;
  s->end = ip_end;
  s->off = q;
  s->q_end = 0;
  s->rules.n = 0;
  s->left = bpf_ntohs(h.ancount);
  s->ttl = 0x7fffffff;
  struct dns_ctx c = {.skb = skb, .s = s};
  bpf_loop(DNS_NAME_STEPS, dns_name_end, &c, 0);
  if (s->q_end == 0) return;
  __u16 qtype[2];  // and class
  if (bpf_skb_load_bytes(skb, s->q_end, qtype, sizeof(qtype))) return;
  if (qtype[1] != DNS_CLASS_IN) return;
  if (qtype[0] != DNS_TYPE_A && !(qtype[0] == DNS_TYPE_AAAA && learns6(pod_ip, server_ip))) return;
  s->qtype = qtype[0];
  s->off = q;
  bpf_loop(DNS_LABELS, dns_match, &c, 0);
  if (s->rules.n == 0) return;
  if (h.flags1 & DNS_FLAG_TC) count(C_DNS_TRUNCATED);
  s->off = s->q_end + sizeof(qtype);
  if (s->qtype == DNS_TYPE_AAAA)
    bpf_loop(DNS_ANSWER_STEPS, dns_answer6, &c, 0);
  else
    bpf_loop(DNS_ANSWER_STEPS, dns_answer, &c, 0);
}

// ingress_snat_reply returns a reply to an egress session to its pod: TCP/UDP
// to the SNAT address and a port of the SNAT range that netdp_snat_rev reserves
// for this remote endpoint, while the session is live and the pod's declaration
// still allows the remote. Anything else is the node's own traffic (TC_ACT_OK).
static __noinline int ingress_snat_reply(struct __sk_buff *skb, struct iphdr *ip, void *data_end) {
  __u8 proto = ip->protocol;
  struct l4_csum l4c;
  struct l4_ports *l4 = l4_header(ip + 1, data_end, proto, &l4c);
  if (!l4) return TC_ACT_OK;
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  if (!sc || sc->snat_ip == 0 || ip->daddr != sc->snat_ip) return TC_ACT_OK;
  __u16 port = bpf_ntohs(l4->dest);
  if (port < sc->port_lo || port > sc->port_hi) return TC_ACT_OK;
  int closing = 0;
  if (proto == IPPROTO_TCP) {
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) return TC_ACT_OK;
    closing = th->fin || th->rst;
  }
  struct snat_rev_key rk = {
      .remote_ip = ip->saddr, .snat_ip = ip->daddr, .remote_port = l4->source, .snat_port = l4->dest, .proto = proto};
  struct snat_rev *rv = bpf_map_lookup_elem(&netdp_snat_rev, &rk);
  if (!rv) return TC_ACT_OK;
  struct snat_rev to;
  if (!snat_rev_read(&to, rv)) {
    count(C_IN_EGRESS_STALE);
    return TC_ACT_OK;
  }
  struct snat_key fk = {
      .pod_ip = to.pod_ip, .remote_ip = ip->saddr, .pod_port = to.pod_port, .remote_port = l4->source, .proto = proto};
  struct snat_val *fv = bpf_map_lookup_elem(&netdp_snat, &fk);
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &to.pod_ip);
  if (!fv || fv->snat_port != l4->dest || !fresh(fv->seen, bpf_ktime_get_coarse_ns(), session_timeout(fv, proto, sc)) ||
      !veth || *veth != to.ifindex || !egress_allowed(to.pod_ip, proto, l4->source, ip->saddr) ||
      egress_lapsed(to.pod_ip)) {
    count(C_IN_EGRESS_STALE);
    return TC_ACT_OK;
  }
  if (closing) {
    if (fv->state != SNAT_CLOSING) fv->state = SNAT_CLOSING;
  } else if (fv->state == SNAT_NEW) {
    fv->state = SNAT_REPLIED;
  }
  __u32 snat_ip = ip->daddr, pod_ip = to.pod_ip;
  __u64 ifindex = to.ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u16 snat_port = l4->dest, pod_port = to.pod_port;
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, to.pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, to.host_mac, ETH_ALEN);
  if (proto == IPPROTO_UDP && l4->source == DNS_PORT)
    dns_learn(skb, pod_ip, ip->saddr, IP_OFF + bpf_ntohs(ip->tot_len));

  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, snat_ip, pod_ip, sizeof(pod_ip))) goto err;
  if (bpf_l4_csum_replace(skb, l4c.off, snat_ip, pod_ip, l4c.flags)) goto err;
  if (bpf_l4_csum_replace(skb, l4c.off, snat_port, pod_port, port_csum_flags(&l4c))) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_DADDR, &pod_ip, sizeof(pod_ip), 0)) goto err;
  if (bpf_skb_store_bytes(skb, L4_OFF_DPORT, &pod_port, sizeof(pod_port), 0)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
  count(C_IN_EGRESS);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_IN_ERR);
}

// Offsets within an Ethernet + option-less IPv4 + ICMP error frame. The quoted
// IPv4 header may carry options: its transport header is found by its IHL.
#define ICMP_OFF L4_OFF
#define ICMP_OFF_CSUM (ICMP_OFF + __builtin_offsetof(struct icmp_head, checksum))
#define QUOTE_OFF (ICMP_OFF + sizeof(struct icmp_head))
#define QUOTE_OFF_CSUM (QUOTE_OFF + __builtin_offsetof(struct iphdr, check))
#define QUOTE_OFF_SADDR (QUOTE_OFF + __builtin_offsetof(struct iphdr, saddr))

// quoted_packet reads the packet that the ICMP error at icmp_off quotes: its IPv4
// header (q) and its ports (p). Returns the offset of the ports from icmp_off, or
// 0 when the quote is not of a TCP/UDP packet from saddr, is of a fragment
// without the ports, or ends before them. ip_end is where the IPv4 packet that
// carries the error ends (a NIC may deliver trailing bytes after it).
// Loaded, not read in place: the quote's length depends on its IHL, and the
// packet need not be linear that far.
static __always_inline __u64 quoted_packet(struct __sk_buff *skb, __u32 icmp_off, __u64 ip_end, __u32 saddr,
                                           struct iphdr *q, struct l4_ports *p) {
  opaque64(ip_end);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  if (bpf_skb_load_bytes(skb, icmp_off + sizeof(struct icmp_head), q, sizeof(*q))) return 0;
  if (q->version != 4 || q->ihl < 5 || (q->frag_off & bpf_htons(IP_OFFSET)) != 0 || q->saddr != saddr) return 0;
  if (q->protocol != IPPROTO_TCP && q->protocol != IPPROTO_UDP) return 0;
  __u64 ports = sizeof(struct icmp_head) + q->ihl * 4;
  opaque64(ports);
  if (icmp_off + ports + sizeof(*p) > ip_end || bpf_skb_load_bytes(skb, icmp_off + ports, p, sizeof(*p))) return 0;
  return ports;
}

// icmp_error_to_pod rewrites an ICMP error (behind Ethernet + option-less IPv4)
// about a packet that left the pod under another source, from_ip:from_port
// (network order), into the error about the packet as the pod sent it.
// Rewritten: the destination, the quoted source address and port (back to the
// pod's), the quoted IPv4 header checksum (q_csum as it arrived), the ICMP
// checksum and the MACs. ports is what quoted_packet returned. The quoted
// TCP/UDP checksum is left as it is: it may lie past the quoted bytes (only 8
// are guaranteed), no receiver checks it (RFC 5508 REQ-3: a NAT does not
// either), and the pod's stack matches the error by addresses and ports.
// The ICMP checksum is updated, not verified: an error that arrived with a bad
// one still has a bad one, and the pod drops it.
// Returns 0, or -1 with the frame possibly changed (the caller drops it).
static __always_inline int icmp_error_to_pod(struct __sk_buff *skb, __u32 from_ip, __u16 from_port, __u32 pod_ip,
                                             __u16 pod_port, __u64 ports, __u16 q_csum, __u8 macs[2 * ETH_ALEN]) {
  __u16 new_csum;
  // The outer destination.
  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, from_ip, pod_ip, sizeof(pod_ip))) return -1;
  if (bpf_skb_store_bytes(skb, IP_OFF_DADDR, &pod_ip, sizeof(pod_ip), 0)) return -1;
  // The quoted source address and its header checksum, then the quoted source port.
  if (bpf_l3_csum_replace(skb, QUOTE_OFF_CSUM, from_ip, pod_ip, sizeof(pod_ip))) return -1;
  if (bpf_skb_store_bytes(skb, QUOTE_OFF_SADDR, &pod_ip, sizeof(pod_ip), 0)) return -1;
  if (bpf_skb_load_bytes(skb, QUOTE_OFF_CSUM, &new_csum, sizeof(new_csum))) return -1;
  if (bpf_skb_store_bytes(skb, ICMP_OFF + ports, &pod_port, sizeof(pod_port), 0)) return -1;
  // The ICMP checksum covers the whole quote (and no pseudo-header): every
  // quoted field changed above.
  if (bpf_l4_csum_replace(skb, ICMP_OFF_CSUM, from_ip, pod_ip, sizeof(pod_ip))) return -1;
  if (bpf_l4_csum_replace(skb, ICMP_OFF_CSUM, q_csum, new_csum, sizeof(new_csum))) return -1;
  if (bpf_l4_csum_replace(skb, ICMP_OFF_CSUM, from_port, pod_port, sizeof(pod_port))) return -1;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, 2 * ETH_ALEN, 0)) return -1;
  return 0;
}

// ingress_snat_icmp returns an ICMP error about an egress session to its pod
// (RFC 5508 REQ-4): an error to the SNAT address (daddr, network order) whose
// quoted packet left from a SNAT port that netdp_snat_rev reserves for the
// quoted destination, while the session is live and the pod's declaration
// still allows that destination — the conditions a reply passes. The error's
// own source (saddr) may be any router on the path, but not one of the node's
// addresses or pods: those never arrive from the NIC. ip_end is where the outer
// IPv4 packet ends. icmp_error_to_pod says what is rewritten.
// Neither the session's time nor its state changes (RFC 7857 §7.1: an ICMP
// error does not keep a mapping alive). Anything else is the node's own
// (TC_ACT_OK).
static __noinline int ingress_snat_icmp(struct __sk_buff *skb, __u32 daddr, __u32 saddr, __u64 ip_end) {
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  if (!sc || sc->snat_ip == 0 || daddr != sc->snat_ip) return TC_ACT_OK;
  if (bpf_map_lookup_elem(&netdp_local_addrs, &saddr) || bpf_map_lookup_elem(&netdp_pod_veth, &saddr)) return TC_ACT_OK;
  struct icmp_head icmp;
  if (bpf_skb_load_bytes(skb, ICMP_OFF, &icmp, sizeof(icmp))) return TC_ACT_OK;
  if (icmp.type != ICMP_DEST_UNREACH && icmp.type != ICMP_TIME_EXCEEDED && icmp.type != ICMP_PARAMETERPROB)
    return TC_ACT_OK;
  // The quote is what the SNAT sent: from the SNAT address.
  struct iphdr q;
  struct l4_ports p;
  __u64 ports = quoted_packet(skb, ICMP_OFF, ip_end, daddr, &q, &p);
  if (!ports) return TC_ACT_OK;
  __u8 proto = q.protocol;
  __u16 port = bpf_ntohs(p.source);
  if (port < sc->port_lo || port > sc->port_hi) return TC_ACT_OK;

  struct snat_rev_key rk = {
      .remote_ip = q.daddr, .snat_ip = q.saddr, .remote_port = p.dest, .snat_port = p.source, .proto = proto};
  struct snat_rev *rv = bpf_map_lookup_elem(&netdp_snat_rev, &rk);
  if (!rv) goto stale;
  struct snat_rev to;
  if (!snat_rev_read(&to, rv)) goto stale;
  struct snat_key fk = {
      .pod_ip = to.pod_ip, .remote_ip = q.daddr, .pod_port = to.pod_port, .remote_port = p.dest, .proto = proto};
  struct snat_val *fv = bpf_map_lookup_elem(&netdp_snat, &fk);
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &to.pod_ip);
  if (!fv || fv->snat_port != p.source || !fresh(fv->seen, bpf_ktime_get_coarse_ns(), session_timeout(fv, proto, sc)) ||
      !veth || *veth != to.ifindex || !egress_allowed(to.pod_ip, proto, p.dest, q.daddr) ||
      egress_lapsed(to.pod_ip))
    goto stale;
  __u32 snat_ip = daddr, pod_ip = to.pod_ip;
  __u64 ifindex = to.ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u16 pod_port = to.pod_port;
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, to.pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, to.host_mac, ETH_ALEN);

  if (icmp_error_to_pod(skb, snat_ip, p.source, pod_ip, pod_port, ports, q.check, macs)) goto err;
  count(C_IN_EGRESS_ICMP);
  return bpf_redirect_peer(ifindex, 0);
stale:
  count(C_IN_EGRESS_ICMP_STALE);
  return TC_ACT_OK;
err:
  return DROP(C_IN_ERR);
}

// record_peer_flow records (or refreshes) the connection a pod of this node
// (src_ip, on the veth the frame came in on, with the MACs it carried) opens to
// the peer port l4->dest of the owner dst_ip, wherever the owner runs: its
// replies are let through only on a recorded connection. An entry from another
// veth (the sender made again under the same IP) is replaced; a current one is
// refreshed at most once per FLOW_REFRESH_NS.
static __always_inline void record_peer_flow(struct __sk_buff *skb, struct ethhdr *eth, __u32 src_ip, __u32 dst_ip,
                                             struct l4_ports *l4, __u8 proto, int pure_syn) {
  struct flow_key fk = {
      .client_ip = src_ip, .pod_ip = dst_ip, .client_port = l4->source, .port = l4->dest, .proto = proto};
  __u64 now = bpf_ktime_get_coarse_ns();
  struct peer_flow nf = {.seen = now, .ifindex = skb->ifindex};
  __builtin_memcpy(nf.pod_mac, eth->h_source, ETH_ALEN);
  __builtin_memcpy(nf.host_mac, eth->h_dest, ETH_ALEN);
  struct peer_flow *pf;
  if (pure_syn) {
    pf = bpf_map_lookup_elem(&netdp_peer_flows_syn, &fk);
    if (!pf || pf->ifindex != nf.ifindex)
      bpf_map_update_elem(&netdp_peer_flows_syn, &fk, &nf, BPF_ANY);
    else if (now - pf->seen > FLOW_REFRESH_NS)
      pf->seen = now;
  } else {
    pf = bpf_map_lookup_elem(&netdp_peer_flows, &fk);
    if (!pf || pf->ifindex != nf.ifindex)
      bpf_map_update_elem(&netdp_peer_flows, &fk, &nf, BPF_ANY);
    else if (now - pf->seen > FLOW_REFRESH_NS)
      pf->seen = now;
  }
}

// ipv4_csum is the header checksum of an option-less IPv4 header whose check
// field is 0.
static __always_inline __u16 ipv4_csum(struct iphdr *h) {
  __u16 *w = (__u16 *)h;
  __u32 sum = 0;
#pragma unroll
  for (int i = 0; i < (int)(sizeof(struct iphdr) / 2); i++) sum += w[i];
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return ~sum;
}

// ipip_encap puts an outer IPv4 header (saddr -> daddr, protocol IPIP, RFC
// 2003) in front of the frame's IPv4 packet, between it and the Ethernet
// header; the caller sends the frame out of the bound NIC, whose FIB and
// neighbour lookup fill in the Ethernet addresses. The outer header copies the
// inner TOS and DF bit, with TTL 64; the identification is the inner one when
// DF is set and random when not (the outer packet may then be fragmented, and
// two pods' inner IDs may collide). flags is what xpeer_fit chose for a GSO
// packet: its segment size shrinks by the 20 bytes (TCP only) unless it
// carries BPF_F_ADJ_ROOM_FIXED_GSO. The caller has checked the size
// (xpeer_fit): nothing is checked or fragmented here.
// Returns 0, or -1 with the frame possibly changed (the caller drops it).
static __always_inline int ipip_encap(struct __sk_buff *skb, __u32 saddr, __u32 daddr, __u64 flags) {
  struct iphdr in;
  if (bpf_skb_load_bytes(skb, IP_OFF, &in, sizeof(in))) return -1;
  if (bpf_skb_adjust_room(skb, sizeof(struct iphdr), BPF_ADJ_ROOM_MAC, flags | BPF_F_ADJ_ROOM_ENCAP_L3_IPV4))
    return -1;
  // Only a GSO packet comes near the limit; segmentation writes each
  // segment's own length.
  __u32 len = bpf_ntohs(in.tot_len) + sizeof(struct iphdr);
  if (len > 0xffff) len = 0xffff;
  struct iphdr out = {
      .version = 4,
      .ihl = 5,
      .tos = in.tos,
      .tot_len = bpf_htons(len),
      .id = (in.frag_off & bpf_htons(IP_DF)) ? in.id : (__u16)bpf_get_prandom_u32(),
      .frag_off = in.frag_off & bpf_htons(IP_DF),
      .ttl = 64,
      .protocol = IPPROTO_IPIP,
      .saddr = saddr,
      .daddr = daddr,
  };
  out.check = ipv4_csum(&out);
  if (bpf_skb_store_bytes(skb, IP_OFF, &out, sizeof(out), 0)) return -1;
  return 0;
}

// What xpeer_fit finds for a pod's packet bound for IPIP.
enum fit {
  FIT,         // fits the NIC once encapsulated (or the NIC is unknown: left to the redirect)
  FIT_ANSWER,  // does not: answer the pod with Fragmentation Needed (too_big_answer)
};

// xpeer_fit checks, before anything is rewritten, whether a pod's packet
// (an option-less IPv4 header, then proto's header at L4_OFF) still fits the
// NIC once 20 bytes of outer header are added (RFC 4459: the pod's link MTU
// does not leave that room; the default pod MTU is the NIC's). The packet is
// not fragmented: one that does not fit is answered (FIT_ANSWER) with the IPv4
// MTU it would have to keep to (*pmtu, the NIC's MTU minus 20), so the pod's
// path MTU discovery (RFC 1191) finds the tunnel's MTU. The answer goes
// whether DF is set or not: nothing here can fragment, and Linux takes the
// next-hop MTU either way. A GSO packet is cut into segments on the way out,
// so its segments are checked instead: segments that fit keep their size
// (*flags = BPF_F_ADJ_ROOM_FIXED_GSO); TCP segments that fit once 20 bytes
// shorter shrink (ipip_encap: the pod's link MTU is the NIC's); anything else
// (UDP GSO, whose segment size is the datagram boundary, or a pod MTU above
// the NIC's) is answered.
// With wg set, the packet goes to that WireGuard device instead: its MTU is the
// NIC's minus what WireGuard adds, so the packet itself must fit it, and
// segments that do not are answered (nothing here shrinks them).
static __always_inline enum fit xpeer_fit(struct __sk_buff *skb, __u32 nic, __u32 wg, __u8 proto, __u32 *pmtu,
                                          __u64 *flags) {
  *flags = 0;
  *pmtu = 0;
  __u32 mtu = 0;
  __u32 add = wg ? 0 : sizeof(struct iphdr);
  // len_diff 20 on the frame as the pod sent it. A GSO packet passes here
  // (flags 0): segmentation sizes its segments. A WireGuard device has no
  // Ethernet header, so the frame's does not count there.
  long rc;
  if (wg)
    rc = bpf_check_mtu(skb, wg, &mtu, -(int)ETH_HLEN, 0);
  else
    rc = bpf_check_mtu(skb, nic, &mtu, sizeof(struct iphdr), 0);
  if (rc < 0 || mtu <= add) return FIT;
  *pmtu = mtu - add;
  if (rc > 0) return FIT_ANSWER;
  __u32 gso = skb->gso_size;
  if (gso == 0) return FIT;
  // One segment's inner IPv4 packet: the headers and gso_size bytes of payload.
  __u32 seg = sizeof(struct iphdr) + gso;
  if (proto == IPPROTO_TCP) {
    __u8 doff;
    if (bpf_skb_load_bytes(skb, L4_OFF + 12, &doff, sizeof(doff))) return FIT;
    seg += (doff >> 4) * 4;
  } else {
    seg += sizeof(struct udphdr);
  }
  if (seg + add <= mtu) {
    *flags = BPF_F_ADJ_ROOM_FIXED_GSO;
    return FIT;
  }
  if (wg) return FIT_ANSWER;
  return proto == IPPROTO_TCP && seg <= mtu ? FIT : FIT_ANSWER;
}

// The ICMP error too_big_answer makes, behind the Ethernet header: its IPv4
// header, the ICMP header and the quoted head of the pod's packet (its IPv4
// header and the first 8 bytes after it, as RFC 792 asks: the ports, and the
// TCP sequence number Linux checks the error against, RFC 5927).
#define PTB_QUOTE (sizeof(struct iphdr) + 8)
struct ptb {
  struct iphdr ip;
  struct icmp_head icmp;
  __u8 quote[PTB_QUOTE];
};

// too_big_answer turns the frame, as the pod sent it (before any rewrite),
// into an ICMP Destination Unreachable / Fragmentation Needed (RFC 792, with
// the next-hop MTU of RFC 1191) from the gateway to the pod, and sends it back
// into the pod. The gateway is the hop that could not forward the packet; its
// address is the pod's next hop, which rp_filter in the pod accepts. A GSO
// packet becomes a plain one (bpf_skb_change_tail resets its GSO state). The
// skb keeps its checksum state: a CHECKSUM_PARTIAL from the pod's stack makes
// the pod take the error without checking its checksum, which is correct
// anyway. Returns the verdict.
static __always_inline int too_big_answer(struct __sk_buff *skb, __u32 pmtu) {
  struct ethhdr e;
  struct ptb a = {};
  if (bpf_skb_load_bytes(skb, 0, &e, sizeof(e))) goto err;
  if (bpf_skb_load_bytes(skb, IP_OFF, a.quote, PTB_QUOTE)) goto err;
  __u32 pod;
  __builtin_memcpy(&pod, a.quote + __builtin_offsetof(struct iphdr, saddr), sizeof(pod));
  a.ip.version = 4;
  a.ip.ihl = 5;
  a.ip.tos = 0xc0;  // internetwork control, as a router's ICMP errors
  a.ip.tot_len = bpf_htons(sizeof(a));
  a.ip.ttl = 64;
  a.ip.protocol = IPPROTO_ICMP;
  a.ip.saddr = PEER_GW_ADDR;
  a.ip.daddr = pod;
  a.ip.check = ipv4_csum(&a.ip);
  a.icmp.type = ICMP_DEST_UNREACH;
  a.icmp.code = ICMP_FRAG_NEEDED;
  a.icmp.rest = bpf_htonl(pmtu & 0xffff);  // unused (16 bits), next-hop MTU (16 bits)
  __s64 sum = bpf_csum_diff(0, 0, (__be32 *)&a.icmp, sizeof(a.icmp) + PTB_QUOTE, 0);
  if (sum < 0) goto err;
  __u32 s = (__u32)sum;
  s = (s & 0xffff) + (s >> 16);
  s = (s & 0xffff) + (s >> 16);
  a.icmp.checksum = ~s;
  // Back the way it came: the pod's MAC becomes the destination.
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, e.h_source, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, e.h_dest, ETH_ALEN);
  if (bpf_skb_change_tail(skb, sizeof(e) + sizeof(a), 0)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF, &a, sizeof(a), 0)) goto err;
  count(C_XPEER_TOO_BIG);
  // The frame came in on the pod's host veth (skb->ifindex): its peer is the pod.
  return bpf_redirect_peer(skb->ifindex, 0);
err:
  return DROP(C_OUT_ERR);
}

// ipip_decap strips the outer IPv4 header in front of the frame's inner one.
// A GRO packet keeps its segment size when the plain decap is refused (UDP
// GRO, whose segment size is the datagram boundary).
static __always_inline int ipip_decap(struct __sk_buff *skb) {
  if (bpf_skb_adjust_room(skb, -(int)sizeof(struct iphdr), BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_DECAP_L3_IPV4) == 0)
    return 0;
  return bpf_skb_adjust_room(skb, -(int)sizeof(struct iphdr), BPF_ADJ_ROOM_MAC,
                             BPF_F_ADJ_ROOM_DECAP_L3_IPV4 | BPF_F_ADJ_ROOM_FIXED_GSO);
}

// ingress_vip_icmp passes an ICMP Fragmentation Needed that an l4lb front sent on
// in IPIP to the pod whose reply it is about. The pod's replies leave with the
// VIP as their source, so a router that cannot pass one tells the VIP, and the
// l4lb encapsulates the error to the node that holds the quoted TCP connection.
// The caller has checked the outer source (an l4lb front), and that the inner
// packet is option-less, whole and to the VIP; ip_end is where it ends.
// Delivered when the quote is of a TCP segment from the VIP and a port of a pod
// (netdp_ports_in) to a client whose flow is live: only then can the pod have
// sent it (netdp_egress asks the same of a reply), so nobody can make the pod
// lower its path MTU to an address it does not talk to. That the quoted
// sequence number is in flight is for the pod's kernel to check (RFC 5927).
// The flow is not refreshed (RFC 7857 §7.1: an ICMP error does not keep a
// mapping alive). Only this error, only about TCP: the l4lb sends no other.
// Anything else is left to the kernel's decap (TC_ACT_OK): the port may be of a
// listener on the node, and without one the kernel ignores the error.
// Not inlined, like the other paths of the ingress (ingress_snat_reply,
// ingress_snat_icmp, ingress_vip, xpeer_ingress): each then has a stack frame of
// its own. In one frame they would leave no room for dns_learn's callbacks (a
// program and what it calls share 512 bytes).
static __noinline int ingress_vip_icmp(struct __sk_buff *skb, __u32 vip, __u64 ip_end) {
  __u32 icmp_off = ICMP_OFF + sizeof(struct iphdr);  // behind the outer header too
  struct icmp_head icmp;
  if (bpf_skb_load_bytes(skb, icmp_off, &icmp, sizeof(icmp))) return TC_ACT_OK;
  if (icmp.type != ICMP_DEST_UNREACH || icmp.code != ICMP_FRAG_NEEDED) return TC_ACT_OK;
  struct iphdr q;
  struct l4_ports p;
  __u64 ports = quoted_packet(skb, icmp_off, ip_end, vip, &q, &p);
  if (!ports || q.protocol != IPPROTO_TCP) return TC_ACT_OK;

  struct port_key key = {.proto = IPPROTO_TCP, .port = p.source};
  struct pod_dest *dst = bpf_map_lookup_elem(&netdp_ports_in, &key);
  if (!dst) {
    count(C_IN_NO_PORT);
    return TC_ACT_OK;
  }
  __u32 pod_ip = dst->pod_ip;
  __u64 ifindex = dst->ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, dst->pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, dst->host_mac, ETH_ALEN);
  struct flow_key fk = {
      .client_ip = q.daddr, .pod_ip = pod_ip, .client_port = p.dest, .port = p.source, .proto = IPPROTO_TCP};
  if (!live_flow(&netdp_flows, &netdp_flows_syn, &fk)) {
    count(C_IN_VIP_ICMP_STALE);
    return TC_ACT_OK;
  }

  if (ipip_decap(skb)) goto err;
  // The pod listens on the VIP's port: only the address was translated.
  if (icmp_error_to_pod(skb, vip, p.source, pod_ip, p.source, ports, q.check, macs)) goto err;
  count(C_IN_VIP_ICMP);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_IN_ERR);
}

// xpeer_out returns where this node's packets to other nodes leave: in IPIP
// (*wg = 0), the outer source (the egress SNAT address, the bound NIC's primary
// IPv4) and the NIC; when encryption is required, the WireGuard device (*wg).
// 0 when what it needs is unset: nothing leaves then.
static __always_inline int xpeer_out(__u64 *src, __u64 *nic, __u64 *wg) {
  __u32 zero = 0;
  *src = *nic = *wg = 0;
  struct xpeer_cfg *xc = bpf_map_lookup_elem(&netdp_xpeer_cfg, &zero);
  if (!xc) return 0;
  if (xc->required) {
    *wg = xc->wg_ifindex;
    return *wg != 0;
  }
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  struct config *cfg = get_config();
  if (!sc || sc->snat_ip == 0 || !cfg || cfg->nic_ifindex == 0) return 0;
  *src = sc->snat_ip;
  *nic = cfg->nic_ifindex;
  return 1;
}

// xpeer_send sends a pod's packet, addressed to a pod of another node, to that
// node: in IPIP out of the NIC, or as it is into the WireGuard device, which
// encrypts it to the key that holds the destination (its AllowedIPs, kept by
// the agent) and drops it when none does. Returns the verdict.
static __always_inline int xpeer_send(struct __sk_buff *skb, __u64 out_ip, __u64 node_ip, __u64 nic, __u64 wg,
                                      __u64 gso_flags, __u32 counter) {
  if (wg) {
    count(counter);
    return bpf_redirect(wg, 0);
  }
  if (ipip_encap(skb, out_ip, node_ip, gso_flags)) {
    return DROP(C_OUT_ERR);
  }
  count(counter);
  return bpf_redirect_neigh(nic, NULL, 0, 0);
}

// xpeer_request passes a pod's TCP/UDP packet to gateway:port on to a pod of
// another node that owns that peer port (netdp_xpeer_ports), when the owner's
// declaration names the sender: DNAT gateway -> owner pod IP (the port and the
// sender's address stay), then on to the owner's node (netdp_xpeer_pods,
// xpeer_send). Records the connection in netdp_peer_flows, as for an owner
// on this node, so the answer may come back. Anything else is dropped.
static __always_inline int xpeer_request(struct __sk_buff *skb, struct ethhdr *eth, struct iphdr *ip,
                                         struct l4_ports *l4, void *data_end, __u8 proto, struct l4_csum *l4c) {
  struct port_key pk = {.proto = proto, .port = l4->dest};
  __u32 *owner = bpf_map_lookup_elem(&netdp_xpeer_ports, &pk);
  if (!owner) goto deny;
  // Kept across helper calls: 64-bit, so their spills stay 64-bit (see egress_snat).
  __u64 src_ip = ip->saddr, dst_ip = *owner;
  opaque64(src_ip);
  opaque64(dst_ip);
  struct peer_allow_key ak = {.src_ip = src_ip, .dst_ip = dst_ip, .proto = proto, .port = l4->dest};
  if (!bpf_map_lookup_elem(&netdp_peer_allow, &ak)) goto deny;
  __u32 o = dst_ip;
  __u32 *node = bpf_map_lookup_elem(&netdp_xpeer_pods, &o);
  if (!node) goto deny;
  __u64 node_ip = *node, out_ip, nic, wg;
  opaque64(node_ip);
  if (!xpeer_out(&out_ip, &nic, &wg)) goto deny;
  opaque64(out_ip);
  opaque64(nic);
  opaque64(wg);
  // Sized before anything is rewritten: a packet too big is answered as the
  // pod sent it (to the gateway), which is what its socket knows.
  __u32 pmtu;
  __u64 gso_flags;
  enum fit fit = xpeer_fit(skb, nic, wg, proto, &pmtu, &gso_flags);
  if (fit != FIT) return too_big_answer(skb, pmtu);
  opaque64(gso_flags);
  int pure_syn = 0;
  if (proto == IPPROTO_TCP) {
    // Checked again where the flags are read (see the local_out path).
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    pure_syn = th->syn && !th->ack;
  }
  record_peer_flow(skb, eth, src_ip, dst_ip, l4, proto, pure_syn);

  __u32 gw = PEER_GW_ADDR, daddr = dst_ip;
  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, gw, daddr, sizeof(daddr))) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, gw, daddr, l4c->flags)) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_DADDR, &daddr, sizeof(daddr), 0)) goto err;
  return xpeer_send(skb, out_ip, node_ip, nic, wg, gso_flags, C_XPEER_OUT);
err:
  return DROP(C_OUT_ERR);
deny:
  return DROP(C_OUT_DENIED);
}

// peer_request passes a pod's TCP/UDP packet to gateway:port on to the pod that
// owns that peer port, when the owner's declaration names the sender: DNAT
// gateway -> owner pod IP (the port and the sender's address stay), the
// owner's MACs, bpf_redirect_peer into the owner. Records the connection so
// the owner may answer. Anything else is dropped. Checked on every packet, so
// a removed declaration cuts live connections too, as the other paths do.
static __always_inline int peer_request(struct __sk_buff *skb, struct ethhdr *eth, struct iphdr *ip,
                                        struct l4_ports *l4, void *data_end, __u8 proto, struct l4_csum *l4c) {
  struct port_key pk = {.proto = proto, .port = l4->dest};
  struct pod_dest *dst = bpf_map_lookup_elem(&netdp_peer_ports, &pk);
  if (!dst) return xpeer_request(skb, eth, ip, l4, data_end, proto, l4c);
  // Kept across helper calls: 64-bit, so their spills stay 64-bit (see egress_snat).
  __u64 src_ip = ip->saddr, dst_ip = dst->pod_ip;
  opaque64(src_ip);
  opaque64(dst_ip);
  if (dst_ip == src_ip) goto deny;  // a pod reaches its own ports over loopback
  struct peer_allow_key ak = {.src_ip = src_ip, .dst_ip = dst_ip, .proto = proto, .port = l4->dest};
  if (!bpf_map_lookup_elem(&netdp_peer_allow, &ak)) goto deny;
  int pure_syn = 0;
  if (proto == IPPROTO_TCP) {
    // Checked again where the flags are read (see the local_out path).
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    pure_syn = th->syn && !th->ack;
  }
  __u64 ifindex = dst->ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, dst->pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, dst->host_mac, ETH_ALEN);

  record_peer_flow(skb, eth, src_ip, dst_ip, l4, proto, pure_syn);

  __u32 gw = PEER_GW_ADDR, daddr = dst_ip;
  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, gw, daddr, sizeof(daddr))) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, gw, daddr, l4c->flags)) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_DADDR, &daddr, sizeof(daddr), 0)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
  count(C_PEER_OUT);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_OUT_ERR);
deny:
  return DROP(C_OUT_DENIED);
}

// peer_reply passes a pod's TCP/UDP packet to another pod of the node only as
// the answer on a connection that pod opened to one of its peer ports, still
// allowed and seen recently: SNAT owner pod IP -> gateway, the dialler's MACs,
// bpf_redirect_peer back into it. Anything else is dropped: a pod reaches
// another pod only through that pod's peer ports.
static __always_inline int peer_reply(struct __sk_buff *skb, struct iphdr *ip, struct l4_ports *l4, void *data_end,
                                      __u8 proto, struct l4_csum *l4c) {
  // Kept across helper calls: 64-bit, so their spills stay 64-bit (see egress_snat).
  __u64 own_ip = ip->saddr, peer_ip = ip->daddr;
  opaque64(own_ip);
  opaque64(peer_ip);
  struct port_key pk = {.proto = proto, .port = l4->source};
  struct pod_dest *own = bpf_map_lookup_elem(&netdp_peer_ports, &pk);
  if (!own || own->pod_ip != (__u32)own_ip) goto deny;
  struct peer_allow_key ak = {.src_ip = peer_ip, .dst_ip = own_ip, .proto = proto, .port = l4->source};
  if (!bpf_map_lookup_elem(&netdp_peer_allow, &ak)) goto deny;
  if (proto == IPPROTO_TCP) {
    // A pure SYN is never a reply. Checked again where the flags are read.
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    if (th->syn && !th->ack) goto deny;
  }
  struct flow_key fk = {
      .client_ip = peer_ip, .pod_ip = own_ip, .client_port = l4->dest, .port = l4->source, .proto = proto};
  // Only to the pod that dialled: the one bound to the veth it dialled from.
  __u32 dialler = peer_ip;
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &dialler);
  if (!veth) goto deny;
  __u64 ifindex = *veth;
  opaque64(ifindex);
  struct peer_flow *pf = live_peer_flow(&netdp_peer_flows, &netdp_peer_flows_syn, &fk, ifindex);
  if (!pf) {
    return DROP(C_OUT_NO_FLOW);
  }
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, pf->pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, pf->host_mac, ETH_ALEN);

  __u32 gw = PEER_GW_ADDR;
  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, (__u32)own_ip, gw, sizeof(gw))) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, (__u32)own_ip, gw, l4c->flags)) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_SADDR, &gw, sizeof(gw), 0)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
  count(C_PEER_REPLY);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_OUT_ERR);
deny:
  return DROP(C_OUT_DENIED);
}

// xpeer_reply passes a pod's TCP/UDP packet to a pod of another node
// (netdp_xpeer_pods) only as the answer on a connection that pod opened to
// one of this pod's peer ports, still allowed, seen recently and from the
// node that still runs the dialler: on to that node (xpeer_send), the
// addresses unchanged (the dialler's node turns the source back into the
// gateway). Anything else is dropped: a pod reaches a pod of another node only
// through that pod's peer ports.
static __always_inline int xpeer_reply(struct __sk_buff *skb, struct iphdr *ip, struct l4_ports *l4, void *data_end,
                                       __u8 proto) {
  // Kept across helper calls: 64-bit, so their spills stay 64-bit (see egress_snat).
  __u64 own_ip = ip->saddr, peer_ip = ip->daddr;
  opaque64(own_ip);
  opaque64(peer_ip);
  struct port_key pk = {.proto = proto, .port = l4->source};
  struct pod_dest *own = bpf_map_lookup_elem(&netdp_peer_ports, &pk);
  if (!own || own->pod_ip != (__u32)own_ip) goto deny;
  struct peer_allow_key ak = {.src_ip = peer_ip, .dst_ip = own_ip, .proto = proto, .port = l4->source};
  if (!bpf_map_lookup_elem(&netdp_peer_allow, &ak)) goto deny;
  if (proto == IPPROTO_TCP) {
    // A pure SYN is never a reply. Checked again where the flags are read.
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    if (th->syn && !th->ack) goto deny;
  }
  struct flow_key fk = {
      .client_ip = peer_ip, .pod_ip = own_ip, .client_port = l4->dest, .port = l4->source, .proto = proto};
  __u32 dialler = peer_ip;
  __u32 *node = bpf_map_lookup_elem(&netdp_xpeer_pods, &dialler);
  if (!node) goto deny;
  __u64 node_ip = *node, out_ip, nic, wg;
  opaque64(node_ip);
  if (!live_peer_flow(&netdp_xpeer_flows, &netdp_xpeer_flows_syn, &fk, node_ip)) {
    return DROP(C_OUT_NO_FLOW);
  }
  if (!xpeer_out(&out_ip, &nic, &wg)) goto deny;
  opaque64(out_ip);
  opaque64(nic);
  opaque64(wg);
  __u32 pmtu;
  __u64 gso_flags;
  enum fit fit = xpeer_fit(skb, nic, wg, proto, &pmtu, &gso_flags);
  if (fit != FIT) return too_big_answer(skb, pmtu);
  opaque64(gso_flags);
  return xpeer_send(skb, out_ip, node_ip, nic, wg, gso_flags, C_XPEER_REPLY);
deny:
  return DROP(C_OUT_DENIED);
}

// xpeer_unwrap makes a packet from another node the frame a pod's veth takes,
// Ethernet + IPv4 + L4 (the caller fills in the MACs): it strips the outer IPv4
// header, or, from the WireGuard device, puts an Ethernet header in front.
static __always_inline int xpeer_unwrap(struct __sk_buff *skb, int wg) {
  if (!wg) return ipip_decap(skb);
  __u16 proto = bpf_htons(ETH_P_IP);
  if (bpf_skb_change_head(skb, ETH_HLEN, 0)) return -1;
  return bpf_skb_store_bytes(skb, __builtin_offsetof(struct ethhdr, h_proto), &proto, sizeof(proto), 0);
}

// xpeer_ingress takes IPIP from the NIC whose inner destination is a pod of
// this node (no l4lb sends that). It is delivered only when the inner source
// is a pod of another node that netdp_xpeer_pods places on the outer source,
// and it is either
//   - the answer on a connection a pod here (the inner destination) opened to
//     that pod's peer port (netdp_xpeer_ports, netdp_peer_allow, a recent entry
//     in netdp_peer_flows, the dialler still on that veth), not a pure SYN:
//     decap, SNAT the owner's IP -> gateway, the dialler's MACs,
//     bpf_redirect_peer into it; or
//   - a packet to a peer port of the inner destination (netdp_peer_ports) whose
//     declaration names the inner source (netdp_peer_allow): decap, the owner's
//     MACs, bpf_redirect_peer into it, and the connection recorded
//     (netdp_xpeer_flows, netdp_xpeer_flows_syn) so the owner may answer.
// Anything else is dropped: from an undeclared node, a source its node does
// not run, to a port the destination did not declare for the source.
//
// outer_src is the outer source, network order. wg: the packet came from the
// WireGuard device (netdp_wg_ingress) and has no outer header: the
// bare inner packet, whose source WireGuard has checked against the key it was
// decrypted with. That key's AllowedIPs are the pods netdp_xpeer_pods places on
// the key's node, so the map alone then names the node. When encryption is
// required, IPIP is refused: its outer source proves nothing.
static __noinline int xpeer_ingress(struct __sk_buff *skb, int wg, __u32 outer_src, struct iphdr *inner,
                                    void *data_end) {
  __u32 zero = 0;
  struct xpeer_cfg *xc = bpf_map_lookup_elem(&netdp_xpeer_cfg, &zero);
  if (!xc || (!wg && xc->required)) goto deny;
  if (!plain_ipv4(inner)) goto deny;
  __u8 proto = inner->protocol;
  struct l4_csum l4c;
  struct l4_ports *l4 = l4_header(inner + 1, data_end, proto, &l4c);
  if (!l4) goto deny;
  // Kept across helper calls: 64-bit, so their spills stay 64-bit (see egress_snat).
  __u64 node_ip = outer_src, src_ip = inner->saddr, dst_ip = inner->daddr;
  opaque64(src_ip);
  opaque64(dst_ip);
  __u32 src = src_ip;
  __u32 *node = bpf_map_lookup_elem(&netdp_xpeer_pods, &src);
  if (!node) goto deny;
  if (wg)
    node_ip = *node;
  else if (*node != (__u32)node_ip)
    goto deny;
  opaque64(node_ip);
  // The agent keeps the remote pods apart from the pods here; checked anyway.
  if (bpf_map_lookup_elem(&netdp_pod_veth, &src)) goto deny;
  int pure_syn = 0;
  if (proto == IPPROTO_TCP) {
    // Read now (the decap invalidates the packet pointers), and checked again
    // where the flags are read (see the egress's local_out path).
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    pure_syn = th->syn && !th->ack;
  }
  __u16 sport = l4->source, dport = l4->dest;
  __u8 macs[2 * ETH_ALEN];
  __u64 ifindex;

  // An answer to a dialler here?
  struct port_key pk = {.proto = proto, .port = sport};
  __u32 *owner = bpf_map_lookup_elem(&netdp_xpeer_ports, &pk);
  if (owner && *owner == (__u32)src_ip && !pure_syn) {
    struct flow_key fk = {
        .client_ip = dst_ip, .pod_ip = src_ip, .client_port = dport, .port = sport, .proto = proto};
    struct peer_allow_key ak = {.src_ip = dst_ip, .dst_ip = src_ip, .proto = proto, .port = sport};
    __u32 dialler = dst_ip;
    __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &dialler);
    ifindex = veth ? *veth : 0;
    opaque64(ifindex);
    struct peer_flow *pf;
    // The flow last, so that no helper call comes before its NULL test (see
    // live_entry).
    if (veth && bpf_map_lookup_elem(&netdp_peer_allow, &ak) &&
        (pf = live_peer_flow(&netdp_peer_flows, &netdp_peer_flows_syn, &fk, ifindex))) {
      __builtin_memcpy(macs, pf->pod_mac, ETH_ALEN);
      __builtin_memcpy(macs + ETH_ALEN, pf->host_mac, ETH_ALEN);
      if (xpeer_unwrap(skb, wg)) goto err;
      __u32 gw = PEER_GW_ADDR, own = src_ip;
      if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, own, gw, sizeof(gw))) goto err;
      if (bpf_l4_csum_replace(skb, l4c.off, own, gw, l4c.flags)) goto err;
      if (bpf_skb_store_bytes(skb, IP_OFF_SADDR, &gw, sizeof(gw), 0)) goto err;
      if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
      count(C_XPEER_IN_REPLY);
      return bpf_redirect_peer(ifindex, 0);
    }
  }

  // A packet to a peer port here.
  pk.port = dport;
  struct pod_dest *dst = bpf_map_lookup_elem(&netdp_peer_ports, &pk);
  if (!dst || dst->pod_ip != (__u32)dst_ip) goto deny;
  struct peer_allow_key ak = {.src_ip = src_ip, .dst_ip = dst_ip, .proto = proto, .port = dport};
  if (!bpf_map_lookup_elem(&netdp_peer_allow, &ak)) goto deny;
  ifindex = dst->ifindex;
  opaque64(ifindex);
  __builtin_memcpy(macs, dst->pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, dst->host_mac, ETH_ALEN);
  struct flow_key fk = {
      .client_ip = src_ip, .pod_ip = dst_ip, .client_port = sport, .port = dport, .proto = proto};
  __u64 now = bpf_ktime_get_coarse_ns();
  struct xpeer_flow nf = {.seen = now, .node_ip = node_ip};
  // An entry from another node (the dialler moved under the same IP) is
  // replaced; a current one is refreshed at most once per FLOW_REFRESH_NS.
  struct xpeer_flow *xf;
  if (pure_syn) {
    xf = bpf_map_lookup_elem(&netdp_xpeer_flows_syn, &fk);
    if (!xf || xf->node_ip != nf.node_ip)
      bpf_map_update_elem(&netdp_xpeer_flows_syn, &fk, &nf, BPF_ANY);
    else if (now - xf->seen > FLOW_REFRESH_NS)
      xf->seen = now;
  } else {
    xf = bpf_map_lookup_elem(&netdp_xpeer_flows, &fk);
    if (!xf || xf->node_ip != nf.node_ip)
      bpf_map_update_elem(&netdp_xpeer_flows, &fk, &nf, BPF_ANY);
    else if (now - xf->seen > FLOW_REFRESH_NS)
      xf->seen = now;
  }
  if (xpeer_unwrap(skb, wg)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
  count(C_XPEER_IN);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_IN_ERR);
deny:
  return DROP(C_XPEER_IN_DENIED);
}

// ipip_to_pod_drop drops an IPIP packet netdp_ingress cannot read in place
// (the inner header at inner_off, cut short or behind outer options) when its
// inner destination is a pod of this node; anything else is left to the kernel.
static __always_inline int ipip_to_pod_drop(struct __sk_buff *skb, __u64 inner_off) {
  __u32 dst;
  if (bpf_skb_load_bytes(skb, inner_off + __builtin_offsetof(struct iphdr, daddr), &dst, sizeof(dst)))
    return TC_ACT_OK;
  if (!bpf_map_lookup_elem(&netdp_pod_veth, &dst)) return TC_ACT_OK;
  return DROP(C_XPEER_IN_DENIED);
}

// Offsets within an Ethernet + IPv6 + TCP/UDP or ICMPv6 error frame.
#define IP6_OFF_SADDR (IP_OFF + __builtin_offsetof(struct ipv6hdr, saddr))
#define IP6_OFF_DADDR (IP_OFF + __builtin_offsetof(struct ipv6hdr, daddr))
#define L4_OFF6 (IP_OFF + sizeof(struct ipv6hdr))
#define ICMP6_OFF_CSUM (L4_OFF6 + __builtin_offsetof(struct icmp_head, checksum))
#define QUOTE6_OFF_SADDR (L4_OFF6 + sizeof(struct icmp_head) + __builtin_offsetof(struct ipv6hdr, saddr))
#define QUOTE6_OFF_L4 (L4_OFF6 + sizeof(struct icmp_head) + sizeof(struct ipv6hdr))

// get_vip6 copies the IPv6 VIP to vip; 0 when there is none.
static __always_inline int get_vip6(struct in6_addr *vip) {
  __u32 zero = 0;
  struct in6_addr *v = bpf_map_lookup_elem(&netdp_vip6, &zero);
  if (!v) return 0;
  *vip = *v;
  return (vip->in6_u.u6_addr32[0] | vip->in6_u.u6_addr32[1] | vip->in6_u.u6_addr32[2] | vip->in6_u.u6_addr32[3]) != 0;
}

// What the IPv6 paths read of a packet. Loaded, not read in place: the headers
// need not be in the linear data that far.
struct packet6 {
  struct ipv6hdr ip;
  struct l4_ports ports;
  __u8 pure_syn;
  __u8 closing;  // a FIN or RST
  __u8 pad[2];
};

// load6 reads the IPv6 packet at off. 0 when it is not TCP or UDP right behind
// the fixed header, or its L4 header is cut short.
static __always_inline int load6(struct __sk_buff *skb, __u32 off, struct packet6 *p) {
  // Filled for the verifier: without CAP_PERFMON, kernels before 6.17 also follow
  // the callers past a return of 0, and refuse what they would then read.
  __builtin_memset(p, 0, sizeof(*p));
  asm volatile("" ::: "memory");
  if (bpf_skb_load_bytes(skb, off, &p->ip, sizeof(p->ip)) || p->ip.version != 6) return 0;
  off += sizeof(p->ip);
  if (p->ip.nexthdr == IPPROTO_TCP) {
    struct tcphdr th;
    if (bpf_ntohs(p->ip.payload_len) < sizeof(th) || bpf_skb_load_bytes(skb, off, &th, sizeof(th))) return 0;
    p->ports.source = th.source;
    p->ports.dest = th.dest;
    p->pure_syn = th.syn && !th.ack;
    p->closing = th.fin || th.rst;
    return 1;
  }
  if (p->ip.nexthdr == IPPROTO_UDP) {
    struct udphdr uh;
    if (bpf_ntohs(p->ip.payload_len) < sizeof(uh) || bpf_skb_load_bytes(skb, off, &uh, sizeof(uh))) return 0;
    p->ports.source = uh.source;
    p->ports.dest = uh.dest;
    return 1;
  }
  return 0;
}

// nat6 rewrites one address (at addr_off) of the frame's IPv6 packet from from
// to to, and the TCP, UDP or ICMPv6 checksum with it (each covers the addresses).
// IPv6 has no header checksum, so the change of the address and that of the L4
// checksum cancel out in skb->csum (CHECKSUM_COMPLETE). bpf_l4_csum_replace
// takes the second into it, as IPv4 needs; bpf_csum_update puts the first
// beside it (and does nothing in the other checksum states). The helper's
// BPF_F_IPV6 does the same, but kernels before 6.16 may refuse it.
// Returns 0, or -1 with the frame possibly changed (the caller drops it).
static __always_inline int nat6(struct __sk_buff *skb, __u32 addr_off, __u8 proto, struct in6_addr *from,
                                struct in6_addr *to) {
  __s64 diff = bpf_csum_diff((__be32 *)from, sizeof(*from), (__be32 *)to, sizeof(*to), 0);
  if (diff < 0) return -1;
  __u32 off = L4_OFF6 + __builtin_offsetof(struct tcphdr, check);
  __u64 flags = BPF_F_PSEUDO_HDR;
  if (proto == IPPROTO_UDP) {
    off = L4_OFF6 + __builtin_offsetof(struct udphdr, check);
    flags |= BPF_F_MARK_MANGLED_0;
  } else if (proto == IPPROTO_ICMPV6) {
    off = ICMP6_OFF_CSUM;
  }
  if (bpf_l4_csum_replace(skb, off, 0, diff, flags)) return -1;
  bpf_csum_update(skb, diff);
  return bpf_skb_store_bytes(skb, addr_off, to, sizeof(*to), 0) ? -1 : 0;
}

// nat6_port rewrites the TCP or UDP port at port_off of the frame's IPv6 packet, and the
// checksum with it. Returns as nat6.
static __always_inline int nat6_port(struct __sk_buff *skb, __u32 port_off, __u8 proto, __u16 from, __u16 to) {
  __u32 off = L4_OFF6 + __builtin_offsetof(struct tcphdr, check);
  __u64 flags = sizeof(to);
  if (proto == IPPROTO_UDP) {
    off = L4_OFF6 + __builtin_offsetof(struct udphdr, check);
    flags |= BPF_F_MARK_MANGLED_0;
  }
  if (bpf_l4_csum_replace(skb, off, from, to, flags)) return -1;
  return bpf_skb_store_bytes(skb, port_off, &to, sizeof(to), 0) ? -1 : 0;
}

// icmp6_error_to_pod rewrites an ICMPv6 error (behind Ethernet + IPv6) about a packet that
// left the pod from the address from into the error about the packet as the pod sent it,
// from the address to: the destination, the quoted source, and the ICMPv6 checksum, which
// covers both: the destination through the pseudo-header (RFC 4443 2.3), the quote as data.
// IPv6 has no header checksum to fix. The quoted port, if it was translated too, and the
// MACs are the caller's. Returns as nat6.
static __always_inline int icmp6_error_to_pod(struct __sk_buff *skb, struct in6_addr *from, struct in6_addr *to) {
  if (nat6(skb, IP6_OFF_DADDR, IPPROTO_ICMPV6, from, to)) return -1;
  // Not pseudo-header (no BPF_F_PSEUDO_HDR): the change of the quoted source and that of
  // the checksum cancel out in skb->csum.
  __s64 diff = bpf_csum_diff((__be32 *)from, sizeof(*from), (__be32 *)to, sizeof(*to), 0);
  if (diff < 0 || bpf_l4_csum_replace(skb, ICMP6_OFF_CSUM, 0, diff, 0)) return -1;
  return bpf_skb_store_bytes(skb, QUOTE6_OFF_SADDR, to, sizeof(*to), 0) ? -1 : 0;
}

// sit_decap strips the outer IPv4 header in front of the frame's IPv6 packet. As
// ipip_decap: a GRO packet that refuses the plain decap keeps its segment size.
static __always_inline int sit_decap(struct __sk_buff *skb) {
  if (bpf_skb_adjust_room(skb, -(int)sizeof(struct iphdr), BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_DECAP_L3_IPV6) == 0)
    return 0;
  return bpf_skb_adjust_room(skb, -(int)sizeof(struct iphdr), BPF_ADJ_ROOM_MAC,
                             BPF_F_ADJ_ROOM_DECAP_L3_IPV6 | BPF_F_ADJ_ROOM_FIXED_GSO);
}

// ingress_vip6_icmp is ingress_vip_icmp for the IPv6 VIP: it passes an ICMPv6
// Packet Too Big that an l4lb front (outer_src) sent on in protocol 41 to the pod
// whose TCP reply it quotes, while the client's flow is live. No IPv6 router
// fragments, so without it a reply too big for the path is lost for good.
// Rewritten: VIP -> the pod's IPv6 address (icmp6_error_to_pod). The port is the pod's own.
// The quoted packet is one a pod sent, so TCP is right behind its fixed header
// (egress_vip6 lets no extension header out). The code is not looked at (RFC 4443 3.2).
// Anything else is left to the kernel's decap (TC_ACT_OK).
static __noinline int ingress_vip6_icmp(struct __sk_buff *skb, __u32 outer_src) {
  struct in6_addr vip;
  if (!get_vip6(&vip)) return TC_ACT_OK;
  if (!bpf_map_lookup_elem(&netdp_lb_srcs, &outer_src)) {
    count(C_IN_NOT_LB_SRC);
    return TC_ACT_OK;
  }
  // The error's header, then what it quotes: both start with an IPv6 header.
  struct ipv6hdr h;
  struct icmp_head icmp;
  struct l4_ports p;
  __u32 off = L4_OFF;  // behind the outer header
  if (bpf_skb_load_bytes(skb, off, &h, sizeof(h))) return TC_ACT_OK;
  // The quoted ports have to be in the packet, not in bytes that trail it.
  if (h.version != 6 || h.nexthdr != IPPROTO_ICMPV6 || !same_ip6(&h.daddr, &vip) ||
      bpf_ntohs(h.payload_len) < sizeof(icmp) + sizeof(h) + sizeof(p))
    return TC_ACT_OK;
  off += sizeof(h);
  if (bpf_skb_load_bytes(skb, off, &icmp, sizeof(icmp)) || icmp.type != ICMPV6_PKT_TOOBIG) return TC_ACT_OK;
  off += sizeof(icmp);
  if (bpf_skb_load_bytes(skb, off, &h, sizeof(h))) return TC_ACT_OK;
  if (h.version != 6 || h.nexthdr != IPPROTO_TCP || !same_ip6(&h.saddr, &vip)) return TC_ACT_OK;
  off += sizeof(h);
  if (bpf_skb_load_bytes(skb, off, &p, sizeof(p))) return TC_ACT_OK;

  struct port_key key = {.proto = IPPROTO_TCP, .port = p.source};
  struct pod_dest *dst = bpf_map_lookup_elem(&netdp_ports_in, &key);
  if (!dst) {
    count(C_IN_NO_PORT);
    return TC_ACT_OK;
  }
  struct flow6_key fk = {.client_ip = h.daddr,
                         .pod_ip = dst->pod_ip,
                         .client_port = p.dest,
                         .port = p.source,
                         .proto = IPPROTO_TCP};
  __u64 ifindex = dst->ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  // The Ethernet header of the frame once the outer header is gone.
  struct ethhdr eth = {.h_proto = bpf_htons(ETH_P_IPV6)};
  __builtin_memcpy(eth.h_dest, dst->pod_mac, ETH_ALEN);
  __builtin_memcpy(eth.h_source, dst->host_mac, ETH_ALEN);
  if (!live_entry(&netdp_flows6, &netdp_flows6_syn, &fk, IPPROTO_TCP)) {
    count(C_IN_VIP_ICMP_STALE);
    return TC_ACT_OK;
  }
  struct in6_addr *pod = bpf_map_lookup_elem(&netdp_pod_ip6, &fk.pod_ip);
  if (!pod) {
    count(C_IN_NO_POD_IP6);
    return TC_ACT_OK;
  }
  struct in6_addr pod_ip6 = *pod;

  if (sit_decap(skb)) goto err;
  if (icmp6_error_to_pod(skb, &vip, &pod_ip6)) goto err;
  if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0)) goto err;
  count(C_IN_VIP_ICMP);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_IN_ERR);
}

// ingress_vip6 steers IPv6 in IPv4 (protocol 41, RFC 4213) from an l4lb front to
// the pod that owns the port, as netdp_ingress does with IPIP: strip the outer
// IPv4 header, DNAT the IPv6 VIP -> the pod's IPv6 address, record the flow.
// Anything else is left to the kernel's decap (TC_ACT_OK), a port of a pod
// without an IPv6 address too.
static __noinline int ingress_vip6(struct __sk_buff *skb, __u32 outer_src) {
  struct in6_addr vip;
  if (!get_vip6(&vip)) return TC_ACT_OK;
  if (!bpf_map_lookup_elem(&netdp_lb_srcs, &outer_src)) {
    count(C_IN_NOT_LB_SRC);
    return TC_ACT_OK;
  }
  struct packet6 p;
  if (!load6(skb, L4_OFF, &p) || !same_ip6(&p.ip.daddr, &vip)) return TC_ACT_OK;
  __u8 proto = p.ip.nexthdr;
  struct port_key key = {.proto = proto, .port = p.ports.dest};
  struct pod_dest *dst = bpf_map_lookup_elem(&netdp_ports_in, &key);
  if (!dst) {
    count(C_IN_NO_PORT);
    return TC_ACT_OK;
  }
  struct flow6_key fk = {.client_ip = p.ip.saddr,
                         .pod_ip = dst->pod_ip,
                         .client_port = p.ports.source,
                         .port = p.ports.dest,
                         .proto = proto};
  __u64 ifindex = dst->ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  // The Ethernet header of the frame once the outer header is gone.
  struct ethhdr eth = {.h_proto = bpf_htons(ETH_P_IPV6)};
  __builtin_memcpy(eth.h_dest, dst->pod_mac, ETH_ALEN);
  __builtin_memcpy(eth.h_source, dst->host_mac, ETH_ALEN);
  struct in6_addr *pod = bpf_map_lookup_elem(&netdp_pod_ip6, &fk.pod_ip);
  if (!pod) {
    count(C_IN_NO_POD_IP6);
    return TC_ACT_OK;
  }
  struct in6_addr pod_ip6 = *pod;

  if (sit_decap(skb)) goto err;
  if (nat6(skb, IP6_OFF_DADDR, proto, &vip, &pod_ip6)) goto err;
  if (bpf_skb_store_bytes(skb, 0, &eth, sizeof(eth), 0)) goto err;
  record_flow(&netdp_flows6, &netdp_flows6_syn, &fk, p.pure_syn);
  count(C_IN_STEERED);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_IN_ERR);
}

// egress_vip6 lets a pod's IPv6 packet from a port of the VIP out only as the reply to a
// client that ingress_vip6 steered in, on the conditions netdp_egress has for IPv4: the
// source is the address of the pod on this veth, the port is declared, it is not a pure
// SYN, the flow is live. SNAT to the IPv6 VIP, out of the bound NIC. TCP or UDP from
// another port is the pod's own (OWN_OUTBOUND, egress_snat6). Anything else is dropped
// (neighbour discovery too: the pod's neighbour entry for its gateway is permanent).
static __noinline int egress_vip6(struct __sk_buff *skb) {
  struct packet6 p;
  if (!load6(skb, IP_OFF, &p)) goto deny;
  __u32 pod_ip = p.ip.saddr.in6_u.u6_addr32[3];
  struct in6_addr *own = bpf_map_lookup_elem(&netdp_pod_ip6, &pod_ip);
  if (!own || !same_ip6(own, &p.ip.saddr)) goto deny;
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &pod_ip);
  if (!veth || *veth != skb->ifindex) goto deny;
  __u8 proto = p.ip.nexthdr;
  struct out_key key = {.pod_ip = pod_ip, .proto = proto, .port = p.ports.source};
  if (!bpf_map_lookup_elem(&netdp_ports_out, &key)) {
    // As over IPv4, a local_ports port starts nothing.
    if (proto == IPPROTO_TCP && bpf_map_lookup_elem(&netdp_local_out, &key)) goto deny;
    return OWN_OUTBOUND;
  }
  if (p.pure_syn) goto deny;
  struct flow6_key fk = {.client_ip = p.ip.daddr,
                         .pod_ip = pod_ip,
                         .client_port = p.ports.dest,
                         .port = p.ports.source,
                         .proto = proto};
  if (!live_entry(&netdp_flows6, &netdp_flows6_syn, &fk, proto)) {
    return DROP(C_OUT_NO_FLOW);
  }
  struct in6_addr vip;
  struct config *cfg = get_config();
  if (!cfg || cfg->nic_ifindex == 0) goto deny;
  __u64 nic = cfg->nic_ifindex;
  opaque64(nic);
  if (!get_vip6(&vip)) goto deny;
  if (nat6(skb, IP6_OFF_SADDR, proto, &p.ip.saddr, &vip)) {
    return DROP(C_OUT_ERR);
  }
  count(C_OUT_SNAT);
  return bpf_redirect_neigh(nic, NULL, 0, 0);
deny:
  return DROP(C_OUT_DENIED);
}

// learned6_allowed is learned_allowed for an IPv6 address.
static __noinline int learned6_allowed(__u32 pod_ip, __u8 proto, __u16 port, struct in6_addr *dst) {
  struct learned6_key k = {.pod_ip = pod_ip, .dst = *dst, .port = port, .proto = proto};
  __u64 now = bpf_ktime_get_coarse_ns();
  int found = learned_state(bpf_map_lookup_elem(&netdp_egress_learned6, &k), pod_ip, EGRESS_ALLOW_TRUSTED6, now);
  if (found == EGRESS_ALLOWED) return found;
  k.port = 0;
  int every = learned_state(bpf_map_lookup_elem(&netdp_egress_learned6, &k), pod_ip, EGRESS_ALLOW_TRUSTED6, now);
  return every != EGRESS_DENIED ? every : found;
}

// egress6_allowed is egress_allowed for an IPv6 destination. The l4lb fronts are known by
// their IPv4 addresses alone, and the pods' IPv6 addresses are a hard range.
static __noinline int egress6_allowed(__u32 pod_ip, __u8 proto, __u16 port, struct in6_addr *dst) {
  if (own_ip6(dst)) return EGRESS_DENIED;
  int bits = -1;
  struct egress_allow_key mark = {
      .prefixlen = EGRESS_ALLOW_FIXED_BITS + 32, .pod_ip = pod_ip, .proto = IPPROTO_IPV6};
  if (bpf_map_lookup_elem(&netdp_egress_allow, &mark)) {
    struct egress_allow6_key ak = {
        .prefixlen = EGRESS_ALLOW_FIXED_BITS + 128, .pod_ip = pod_ip, .proto = proto, .port = port, .dst = *dst};
    __u8 *b = bpf_map_lookup_elem(&netdp_egress_allow6, &ak);
    if (b) bits = *b;
    ak.port = 0;
    b = bpf_map_lookup_elem(&netdp_egress_allow6, &ak);
    if (b && (int)*b > bits) bits = *b;
  }
  struct egress_except6_key ek = {.prefixlen = 128, .dst = *dst};
  struct egress_except *ex = bpf_map_lookup_elem(&netdp_egress_except6, &ek);
  if (bits >= 0 && !(ex && (ex->hard || (int)ex->bits > bits))) return EGRESS_ALLOWED;
  // As over IPv4, a learned address opens no except range: the node's networks are among them.
  if (ex) return EGRESS_DENIED;
  return learned6_allowed(pod_ip, proto, port, dst);
}

#define REMOTE6_TRIES 4

// remote6_id returns what stands for the remote address dst in the session tables, or 0.
// An address without an ID gets one if make is set and the pod has room for the session
// that it is for.
static __noinline __u32 remote6_id(struct in6_addr *dst, __u32 pod_ip, int make) {
  __u64 now = bpf_ktime_get_coarse_ns();
  struct remote6 *r = bpf_map_lookup_elem(&netdp_remote6, dst);
  if (r) {
    // Before the session is looked up or made: the sweep keeps an address seen lately.
    if (now - r->seen > FLOW_REFRESH_NS) r->seen = now;
    return r->id;
  }
  if (!make || bpf_map_lookup_elem(&netdp_snat_over, &pod_ip) || !snat_room(pod_ip)) return 0;
  struct remote6 v = {.seen = now};
#pragma unroll
  for (int i = 0; i < REMOTE6_TRIES; i++) {
    v.id = bpf_htonl(0xF0000000 | bpf_get_prandom_u32());
    if (bpf_map_update_elem(&netdp_remote6_addr, &v.id, dst, BPF_NOEXIST)) continue;
    if (bpf_map_update_elem(&netdp_remote6, dst, &v, BPF_NOEXIST) == 0) return v.id;
    // Another CPU was faster, or the table is full.
    bpf_map_delete_elem(&netdp_remote6_addr, &v.id);
    r = bpf_map_lookup_elem(&netdp_remote6, dst);
    return r ? r->id : 0;
  }
  return 0;
}

// egress_snat6 is egress_snat for IPv6: for the packets for which egress_vip6, which
// checked their source, returned OWN_OUTBOUND.
static __noinline int egress_snat6(struct __sk_buff *skb) {
  struct packet6 p;
  if (!load6(skb, IP_OFF, &p)) goto deny;
  __u32 zero = 0;
  struct snat6_cfg *sc = bpf_map_lookup_elem(&netdp_snat6_cfg, &zero);
  struct config *cfg = get_config();
  if (!sc || sc->id == 0 || !cfg || cfg->nic_ifindex == 0) goto deny;
  struct in6_addr snat = sc->addr;
  __u32 snat_id = sc->id;
  __u64 nic = cfg->nic_ifindex;
  opaque64(nic);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u8 proto = p.ip.nexthdr;
  struct snat_key fk = {.pod_ip = p.ip.saddr.in6_u.u6_addr32[3],
                        .pod_port = p.ports.source,
                        .remote_port = p.ports.dest,
                        .proto = proto};
  int allowed = egress6_allowed(fk.pod_ip, proto, p.ports.dest, &p.ip.daddr);
  if (allowed == EGRESS_DENIED) goto deny;
  if (egress_lapsed(fk.pod_ip)) return DROP(C_OUT_EGRESS_LAPSED);
  int opens = proto == IPPROTO_UDP || p.pure_syn;
  // Past its TTL, a learned address opens no session, so it needs no ID.
  fk.remote_ip = remote6_id(&p.ip.daddr, fk.pod_ip, opens && allowed != EGRESS_EXPIRED);
  if (!fk.remote_ip) {
    if (!opens) goto deny;
    if (allowed == EGRESS_EXPIRED) return DROP(C_OUT_EGRESS_EXPIRED);
    return DROP(C_OUT_EGRESS_FULL);
  }
  int session = session_port(skb, &fk, snat_id,
                             (p.pure_syn ? SESSION_SYN : 0) | (p.closing ? SESSION_CLOSING : 0) |
                                 (allowed == EGRESS_EXPIRED ? SESSION_EXPIRED : 0));
  if (!(session & SESSION_PORT)) return session;
  if (nat6(skb, IP6_OFF_SADDR, proto, &p.ip.saddr, &snat) ||
      nat6_port(skb, L4_OFF6, proto, p.ports.source, (__u16)session))
    return DROP(C_OUT_ERR);
  count(C_OUT_EGRESS);
  return bpf_redirect_neigh(nic, NULL, 0, 0);
deny:
  return DROP(C_OUT_DENIED);
}

// What session6 finds.
#define SESSION6_NONE 0   // the port is not reserved for this remote end: the node's own
#define SESSION6_STALE 1  // reserved, but the session is over, moved, or no longer allowed
#define SESSION6_LIVE 2

// What session6 is asked for.
#define SESSION6_REPLY 0
#define SESSION6_CLOSING 1  // a reply with a FIN or RST
#define SESSION6_ERROR 2    // an ICMPv6 error about it: its state stays

// in_snat_range reports whether the port (network order) is one of the egress SNAT's.
static __always_inline int in_snat_range(__u16 port) {
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  __u16 p = bpf_ntohs(port);
  return sc && p >= sc->port_lo && p <= sc->port_hi;
}

// session6 finds the egress session that a packet from the NIC belongs to, on the
// conditions ingress_snat_reply has, and copies its reservation to to. ports: the remote
// end's, then the SNAT port.
static __noinline int session6(struct in6_addr *remote, struct l4_ports *ports, __u8 proto, struct snat_rev *to,
                               int what) {
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  struct snat6_cfg *sc6 = bpf_map_lookup_elem(&netdp_snat6_cfg, &zero);
  if (!sc || !sc6) return SESSION6_NONE;
  if (!in_snat_range(ports->dest)) return SESSION6_NONE;
  struct remote6 *r = bpf_map_lookup_elem(&netdp_remote6, remote);
  if (!r) return SESSION6_NONE;
  struct snat_rev_key rk = {.remote_ip = r->id,
                            .snat_ip = sc6->id,
                            .remote_port = ports->source,
                            .snat_port = ports->dest,
                            .proto = proto};
  struct snat_rev *rv = bpf_map_lookup_elem(&netdp_snat_rev, &rk);
  if (!rv) return SESSION6_NONE;
  if (!snat_rev_read(to, rv)) return SESSION6_STALE;
  struct snat_key fk = {.pod_ip = to->pod_ip,
                        .remote_ip = rk.remote_ip,
                        .pod_port = to->pod_port,
                        .remote_port = ports->source,
                        .proto = proto};
  struct snat_val *fv = bpf_map_lookup_elem(&netdp_snat, &fk);
  if (!fv || fv->snat_port != ports->dest || !fresh(fv->seen, bpf_ktime_get_coarse_ns(), session_timeout(fv, proto, sc)))
    return SESSION6_STALE;
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &fk.pod_ip);
  if (!veth || *veth != to->ifindex || egress6_allowed(fk.pod_ip, proto, ports->source, remote) == EGRESS_DENIED ||
      egress_lapsed(fk.pod_ip))
    return SESSION6_STALE;
  if (what == SESSION6_CLOSING) {
    if (fv->state != SNAT_CLOSING) fv->state = SNAT_CLOSING;
  } else if (what == SESSION6_REPLY && fv->state == SNAT_NEW) {
    fv->state = SNAT_REPLIED;
  }
  return SESSION6_LIVE;
}

// ingress_snat6_reply is ingress_snat_reply for IPv6.
static __noinline int ingress_snat6_reply(struct __sk_buff *skb, struct in6_addr *snat) {
  struct packet6 p;
  if (!load6(skb, IP_OFF, &p) || !same_ip6(&p.ip.daddr, snat)) return TC_ACT_OK;
  __u8 proto = p.ip.nexthdr;
  struct snat_rev to = {};
  int found = session6(&p.ip.saddr, &p.ports, proto, &to, p.closing ? SESSION6_CLOSING : SESSION6_REPLY);
  if (found == SESSION6_NONE) return TC_ACT_OK;
  struct in6_addr *pod = found == SESSION6_LIVE ? bpf_map_lookup_elem(&netdp_pod_ip6, &to.pod_ip) : NULL;
  if (!pod) {
    count(C_IN_EGRESS_STALE);
    return TC_ACT_OK;
  }
  struct in6_addr pod_ip6 = *pod;
  __u64 ifindex = to.ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, to.pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, to.host_mac, ETH_ALEN);
  if (nat6(skb, IP6_OFF_DADDR, proto, &p.ip.daddr, &pod_ip6) ||
      nat6_port(skb, L4_OFF6 + sizeof(__u16), proto, p.ports.dest, to.pod_port) ||
      bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0))
    return DROP(C_IN_ERR);
  count(C_IN_EGRESS);
  return bpf_redirect_peer(ifindex, 0);
}

// ingress_snat6_icmp is ingress_snat_icmp for ICMPv6 (RFC 4443): Destination Unreachable,
// Packet Too Big, Time Exceeded and Parameter Problem. Packet Too Big is the one that a
// connection needs to live: no IPv6 router fragments.
static __noinline int ingress_snat6_icmp(struct __sk_buff *skb, struct in6_addr *snat) {
  // The error's header, then what it quotes: both start with an IPv6 header.
  struct ipv6hdr h;
  struct icmp_head icmp;
  struct l4_ports p;
  __u32 off = IP_OFF;
  if (bpf_skb_load_bytes(skb, off, &h, sizeof(h))) return TC_ACT_OK;
  if (h.version != 6 || h.nexthdr != IPPROTO_ICMPV6 || !same_ip6(&h.daddr, snat) ||
      bpf_ntohs(h.payload_len) < sizeof(icmp) + sizeof(h) + sizeof(p) ||
      bpf_map_lookup_elem(&netdp_local_addrs6, &h.saddr))
    return TC_ACT_OK;
  off += sizeof(h);
  if (bpf_skb_load_bytes(skb, off, &icmp, sizeof(icmp)) || icmp.type < ICMPV6_DEST_UNREACH ||
      icmp.type > ICMPV6_PARAMPROB)
    return TC_ACT_OK;
  off += sizeof(icmp);
  if (bpf_skb_load_bytes(skb, off, &h, sizeof(h))) return TC_ACT_OK;
  if (h.version != 6 || (h.nexthdr != IPPROTO_TCP && h.nexthdr != IPPROTO_UDP) || !same_ip6(&h.saddr, snat))
    return TC_ACT_OK;
  off += sizeof(h);
  if (bpf_skb_load_bytes(skb, off, &p, sizeof(p))) return TC_ACT_OK;
  __u16 snat_port = p.source;
  p.source = p.dest;  // as session6 has them
  p.dest = snat_port;
  struct snat_rev to = {};
  int found = session6(&h.daddr, &p, h.nexthdr, &to, SESSION6_ERROR);
  if (found == SESSION6_NONE && !in_snat_range(snat_port)) return TC_ACT_OK;
  struct in6_addr *pod = found == SESSION6_LIVE ? bpf_map_lookup_elem(&netdp_pod_ip6, &to.pod_ip) : NULL;
  if (!pod) {
    count(C_IN_EGRESS_ICMP_STALE);
    return TC_ACT_OK;
  }
  struct in6_addr pod_ip6 = *pod;
  __u64 ifindex = to.ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, to.pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, to.host_mac, ETH_ALEN);
  __u16 pod_port = to.pod_port;
  if (icmp6_error_to_pod(skb, &h.saddr, &pod_ip6) ||
      bpf_l4_csum_replace(skb, ICMP6_OFF_CSUM, snat_port, pod_port, sizeof(pod_port)) ||
      bpf_skb_store_bytes(skb, QUOTE6_OFF_L4, &pod_port, sizeof(pod_port), 0) ||
      bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0))
    return DROP(C_IN_ERR);
  count(C_IN_EGRESS_ICMP);
  return bpf_redirect_peer(ifindex, 0);
}

// ingress6 takes IPv6 from the NIC: what belongs to the pods' egress sessions goes to
// them, all else is the node's own (TC_ACT_OK).
static __noinline int ingress6(struct __sk_buff *skb) {
  __u32 zero = 0;
  struct snat6_cfg *sc = bpf_map_lookup_elem(&netdp_snat6_cfg, &zero);
  if (!sc || sc->id == 0) return TC_ACT_OK;
  struct in6_addr snat = sc->addr;
  __u8 nexthdr = 0;
  bpf_skb_load_bytes(skb, IP_OFF + __builtin_offsetof(struct ipv6hdr, nexthdr), &nexthdr, sizeof(nexthdr));
  return nexthdr == IPPROTO_ICMPV6 ? ingress_snat6_icmp(skb, &snat) : ingress_snat6_reply(skb, &snat);
}

// ingress_vip steers a client's TCP/UDP packet to the VIP, from an l4lb front in IPIP,
// into the pod that has the port. inner is the packet inside, option-less and whole.
// Not inlined, for the stack (see ingress_vip_icmp): what netdp_ingress itself uses
// is missing on its longest path, to dns_learn's callbacks.
static __noinline int ingress_vip(struct __sk_buff *skb, __u32 vip, struct iphdr *inner, void *data_end) {
  __u8 proto = inner->protocol;
  struct l4_csum l4c;
  struct l4_ports *l4 = l4_header(inner + 1, data_end, proto, &l4c);
  if (!l4) return TC_ACT_OK;

  struct port_key key = {.proto = proto, .port = l4->dest};
  struct pod_dest *dst = bpf_map_lookup_elem(&netdp_ports_in, &key);
  if (!dst) {
    count(C_IN_NO_PORT);
    return TC_ACT_OK;
  }
  __u32 pod_ip = dst->pod_ip;
  __u32 ifindex = dst->ifindex;
  struct flow_key fk = {
      .client_ip = inner->saddr, .pod_ip = pod_ip, .client_port = l4->source, .port = l4->dest, .proto = proto};
  // Read the flags now: the decap below invalidates the packet pointers. The
  // TCP header is checked again here, as in the egress (speculative paths).
  int pure_syn = 0;
  if (proto == IPPROTO_TCP) {
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) return TC_ACT_OK;
    pure_syn = th->syn && !th->ack;
  }
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, dst->pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, dst->host_mac, ETH_ALEN);

  // Strip the outer IPv4 header (the Ethernet header stays in front).
  if (bpf_skb_adjust_room(skb, -(int)sizeof(struct iphdr), BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_DECAP_L3_IPV4)) goto err;
  // DNAT VIP -> pod IP, fixing the IPv4 and the L4 (pseudo-header) checksums.
  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, vip, pod_ip, sizeof(pod_ip))) goto err;
  if (bpf_l4_csum_replace(skb, l4c.off, vip, pod_ip, l4c.flags)) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_DADDR, &pod_ip, sizeof(pod_ip), 0)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;

  record_flow(&netdp_flows, &netdp_flows_syn, &fk, pure_syn);

  count(C_IN_STEERED);
  return bpf_redirect_peer(ifindex, 0);
err:
  return DROP(C_IN_ERR);
}

static __always_inline int ingress(struct __sk_buff *skb) {
  // The headers are read in place; the longest are IPIP's: Ethernet, two IPv4, TCP.
  // Without them nothing here can tell whose the packet is, so it does not go on to
  // the kernel, which would decap IPIP to a pod unchecked.
  if (pull_headers(skb, L4_OFF + sizeof(struct iphdr))) return DROP(C_IN_ERR);
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  struct ethhdr *eth = data;
  struct iphdr *outer = (void *)(eth + 1);
  struct iphdr *inner = (void *)(outer + 1);
  if ((void *)(outer + 1) > data_end) return TC_ACT_OK;
  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) return ingress6(skb);
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;
  if (!plain_ipv4(outer)) {
    // IPIP with options or in fragments is never a peer packet (netdp
    // sends neither). One to a pod of this node is dropped, so that the kernel
    // cannot decap it unchecked: dropping the first fragment is enough, as
    // the kernel cannot reassemble the rest without it.
    if (outer->version == 4 && outer->ihl >= 5 && outer->protocol == IPPROTO_IPIP &&
        (outer->frag_off & bpf_htons(IP_OFFSET)) == 0)
      return ipip_to_pod_drop(skb, IP_OFF + outer->ihl * 4);
    return TC_ACT_OK;
  }
  if (outer->protocol == IPPROTO_ICMP)
    return ingress_snat_icmp(skb, outer->daddr, outer->saddr, IP_OFF + bpf_ntohs(outer->tot_len));
  if (outer->protocol == IPPROTO_IPV6) {
    // Told apart here, not in ingress_vip6: one's stack frame does not add to the
    // other's.
    __u32 outer_src = outer->saddr;
    __u8 nexthdr = 0;
    bpf_skb_load_bytes(skb, L4_OFF + __builtin_offsetof(struct ipv6hdr, nexthdr), &nexthdr, sizeof(nexthdr));
    return nexthdr == IPPROTO_ICMPV6 ? ingress_vip6_icmp(skb, outer_src) : ingress_vip6(skb, outer_src);
  }
  if (outer->protocol != IPPROTO_IPIP) return ingress_snat_reply(skb, outer, data_end);
  if ((void *)(inner + 1) > data_end) return ipip_to_pod_drop(skb, L4_OFF);

  int lb = bpf_map_lookup_elem(&netdp_lb_srcs, &outer->saddr) != NULL;
  struct config *cfg = get_config();
  if (!lb || !cfg || cfg->vip == 0 || inner->daddr != cfg->vip) {
    // Not the l4lb's steering. IPIP to a pod of this node can only be a peer
    // connection from another node: delivered or dropped, never left to the
    // kernel (whose IPIP decap and forwarding would pass it unchecked).
    __u32 idst = inner->daddr;
    if (bpf_map_lookup_elem(&netdp_pod_veth, &idst)) return xpeer_ingress(skb, 0, outer->saddr, inner, data_end);
    if (!lb) count(C_IN_NOT_LB_SRC);
    return TC_ACT_OK;
  }
  if (!plain_ipv4(inner)) return TC_ACT_OK;
  if (inner->protocol == IPPROTO_ICMP) return ingress_vip_icmp(skb, cfg->vip, L4_OFF + bpf_ntohs(inner->tot_len));
  return ingress_vip(skb, cfg->vip, inner, data_end);
}

SEC("tc")
int netdp_ingress(struct __sk_buff *skb) {
  return verdict(skb, ingress(skb));
}

// netdp_wg_ingress takes what the WireGuard device decrypted: bare IPv4
// packets, no Ethernet header. Only peer connections come this way, so
// everything xpeer_ingress does not deliver is dropped here: nothing from
// another node's key reaches the node's own stack.
static __always_inline int wg_ingress(struct __sk_buff *skb) {
  if (skb->protocol != bpf_htons(ETH_P_IP)) goto deny;
  // Read in place, as in ingress; no Ethernet header here.
  if (pull_headers(skb, sizeof(struct iphdr))) return DROP(C_IN_ERR);
  struct iphdr *ip = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;
  if ((void *)(ip + 1) > data_end) goto deny;
  // A pod of this node, as on the NIC: an answer or a peer port needs one.
  __u32 dst = ip->daddr;
  if (!bpf_map_lookup_elem(&netdp_pod_veth, &dst)) goto deny;
  return xpeer_ingress(skb, 1, 0, ip, data_end);
deny:
  return DROP(C_XPEER_IN_DENIED);
}

SEC("tc")
int netdp_wg_ingress(struct __sk_buff *skb) {
  return verdict(skb, wg_ingress(skb));
}

// egress_ipv4 is netdp_egress for an IPv4 packet, but for a pod's own outbound one
// (OWN_OUTBOUND, see egress_snat). It and egress_vip6 have stack
// frames of their own: in one, or one below the other, they would not fit the
// 512 bytes a program and what it calls share.
static __noinline int egress_ipv4(struct __sk_buff *skb) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  struct ethhdr *eth = data;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) goto deny;
  if (!plain_ipv4(ip)) goto deny;
  // The source must be the pod of this veth (skb->ifindex: the device this
  // program runs on). Without this, a pod with CAP_NET_RAW could put another
  // pod's IP in the source and pass that pod's port and flow checks.
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &ip->saddr);
  if (!veth || *veth != skb->ifindex) goto deny;
  // Whether the destination is another pod of the node. Keyed by a copy of the
  // address, so no packet pointer is kept across the call for it.
  __u32 daddr = ip->daddr;
  int to_pod = bpf_map_lookup_elem(&netdp_pod_veth, &daddr) != NULL;
  __u8 proto = ip->protocol;
  struct l4_csum l4c;
  struct l4_ports *l4 = l4_header(ip + 1, data_end, proto, &l4c);
  if (!l4) goto deny;

  // Pod to pod on this node: only through the peer ports, and decided before
  // the paths below, so a reply from a port that is also a VIP or local_ports
  // port of the pod is not taken by them.
  if (daddr == PEER_GW_ADDR) return peer_request(skb, eth, ip, l4, data_end, proto, &l4c);
  if (to_pod) return peer_reply(skb, ip, l4, data_end, proto, &l4c);
  // Pod to a pod of another node: likewise, only as a peer port's answer.
  if (bpf_map_lookup_elem(&netdp_xpeer_pods, &daddr)) return xpeer_reply(skb, ip, l4, data_end, proto);

  struct out_key key = {.pod_ip = ip->saddr, .proto = proto, .port = l4->source};
  if (!bpf_map_lookup_elem(&netdp_ports_out, &key)) {
    if (proto == IPPROTO_TCP && bpf_map_lookup_elem(&netdp_local_out, &key)) {
      // A pure SYN is never a reply: without this, a process in the pod bound
      // to the declared port could open connections from it.
      // l4_header checked the whole TCP header, but only on its TCP branch:
      // without CAP_PERFMON, kernels before 6.17 also verify the speculative
      // path that arrives here from the UDP branch (8 bytes checked) and refuse
      // the load. Check again where the flags are read.
      struct tcphdr *th = (struct tcphdr *)l4;
      if ((void *)(th + 1) > data_end) goto deny;
      if (th->syn && !th->ack) goto deny;
      if (!bpf_map_lookup_elem(&netdp_local_addrs, &ip->daddr)) goto deny;
      count(C_OUT_LOCAL);
      return TC_ACT_OK;
    }
    return OWN_OUTBOUND;
  }
  if (proto == IPPROTO_TCP) {
    // A pure SYN is never a reply. Re-check the TCP header where the flags are
    // read, for the same reason as on the local_out path above.
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    if (th->syn && !th->ack) goto deny;
  }
  // Only to a client the ingress steered into this pod, recently enough.
  struct flow_key fk = {
      .client_ip = ip->daddr, .pod_ip = ip->saddr, .client_port = l4->dest, .port = l4->source, .proto = proto};
  if (!live_flow(&netdp_flows, &netdp_flows_syn, &fk)) {
    return DROP(C_OUT_NO_FLOW);
  }

  struct config *cfg = get_config();
  if (!cfg || cfg->vip == 0 || cfg->nic_ifindex == 0) goto deny;
  __u32 vip = cfg->vip;
  __u32 pod_ip = ip->saddr;
  __u32 nic = cfg->nic_ifindex;

  // SNAT pod IP -> VIP so the client sees the reply come from the address it
  // dialled (DSR: the reply does not go back through l4lb).
  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, pod_ip, vip, sizeof(vip))) goto err;
  if (bpf_l4_csum_replace(skb, l4c.off, pod_ip, vip, l4c.flags)) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_SADDR, &vip, sizeof(vip), 0)) goto err;

  count(C_OUT_SNAT);
  // FIB lookup + neighbor resolution fill in the L2 header for the NIC.
  return bpf_redirect_neigh(nic, NULL, 0, 0);
err:
  return DROP(C_OUT_ERR);
deny:
  return DROP(C_OUT_DENIED);
}

static __always_inline int egress(struct __sk_buff *skb) {
  struct ethhdr *eth = (void *)(long)skb->data;
  if ((void *)(eth + 1) > (void *)(long)skb->data_end) goto deny;
  if (eth->h_proto == bpf_htons(ETH_P_ARP)) return TC_ACT_OK;
  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    int ret = egress_ipv4(skb);
    return ret == OWN_OUTBOUND ? egress_snat(skb) : ret;
  }
  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    int ret = egress_vip6(skb);
    return ret == OWN_OUTBOUND ? egress_snat6(skb) : ret;
  }
deny:
  return DROP(C_OUT_DENIED);
}

SEC("tc")
int netdp_egress(struct __sk_buff *skb) {
  return verdict(skb, egress(skb));
}

char _license[] SEC("license") = "GPL";
