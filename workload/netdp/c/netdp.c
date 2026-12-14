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
//     anything else -> TC_ACT_OK (popcache's kernel IPIP decap still handles it).
//
//   netdp_egress   (tcx ingress on each pod's host-side veth = what the pod sends)
//     ARP -> TC_ACT_OK (the node resolves the pod's MAC).
//     IPv4 whose source is not the pod IP bound to this veth (netdp_pod_veth)
//       -> TC_ACT_SHOT: a pod cannot speak as another pod of the node, whose
//          ports and flows every check below is keyed by.
//     TCP/UDP from <pod IP, proto, sport in ports_out>, not a pure TCP SYN,
//     to a client whose flow netdp_flows (or, for TCP, netdp_flows_syn) holds
//     and has not expired
//       -> SNAT pod IP -> VIP, bpf_redirect_neigh out of the bound NIC.
//       A declared port alone is not enough: a process bound to it could
//       otherwise start TCP connections or send UDP to anyone, from the VIP.
//     TCP from <pod IP, tcp, sport in local_out> (a local_ports reply to the
//       agent's relay on the node), addressed to one of the node's own
//       addresses (local_addrs) and not a pure SYN -> TC_ACT_OK, unchanged.
//     anything else -> TC_ACT_SHOT: a pod starts nothing on its own — not to the
//       node's addresses (which the relay's host route makes reachable), not to
//       the LAN, not over IPv6 or ICMP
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
//          drawn from the agent's range (netdp_snat_cfg) and reserved in
//          netdp_snat_rev. SNAT pod IP:port -> node IP:port,
//          bpf_redirect_neigh out of the bound NIC.
//
//   netdp_ingress, non-IPIP TCP/UDP to the SNAT address and a port in the SNAT
//   range whose netdp_snat_rev entry points at a live session that is still
//   allowed
//     -> DNAT back to pod IP:port, bpf_redirect_peer into the pod.
//     anything else -> TC_ACT_OK (the node's own traffic).
//
// The VIP NAT is stateless: (proto, port) maps 1:1 to one pod, so no conntrack.
// The egress SNAT keeps per-session state (netdp_snat, netdp_snat_rev).
// The flow table only gates replies; it never changes how a packet is rewritten.
// Only what the client sends (ingress) creates or refreshes a flow: a pod that
// keeps sending cannot keep its flow alive.
// A UDP checksum of 0 means "not computed" and stays 0 (BPF_F_MARK_MANGLED_0).
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef BPF_F_ADJ_ROOM_DECAP_L3_IPV4
#define BPF_F_ADJ_ROOM_DECAP_L3_IPV4 (1ULL << 7)
#endif

#define IP_MF 0x2000
#define IP_OFFSET 0x1FFF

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

enum counter {
  C_IN_STEERED,     // decapped + redirected into a pod
  C_IN_NOT_LB_SRC,  // IPIP whose outer source is not a known l4lb (left alone)
  C_IN_NO_PORT,     // IPIP to VIP from an l4lb but no pod owns the port (left alone)
  C_IN_ERR,         // a helper failed mid-rewrite (dropped)
  C_OUT_SNAT,       // reply SNATed + redirected out
  C_OUT_ERR,
  C_OUT_LOCAL,      // local_ports reply passed to the node's relay
  C_OUT_DENIED,     // anything else the pod sent (dropped)
  C_OUT_NO_FLOW,    // from a VIP port, but to no client steered in recently (dropped)
  C_OUT_EGRESS,     // a pod's own outbound packet, SNATed to the node + redirected out
  C_OUT_EGRESS_FULL,  // allowed, but no free SNAT port for a new session (dropped)
  C_IN_EGRESS,      // a reply to an egress session, DNATed + redirected into the pod
  C_IN_EGRESS_STALE,  // to a reserved SNAT port whose session expired or moved (left alone)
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
// 64 + the destination prefix length. Value: the destination prefix length.
struct egress_allow_key {
  __u32 prefixlen;
  __u32 pod_ip;  // network order
  __u8 proto;
  __u8 pad;
  __u16 port;  // network order; 0 = every port
  __u32 dst;   // network order
};

#define EGRESS_ALLOW_FIXED_BITS 64

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 8192);
  __type(key, struct egress_allow_key);
  __type(value, __u8);
  __uint(map_flags, BPF_F_NO_PREALLOC);
} netdp_egress_allow SEC(".maps");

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
  __u8 pad[5];
};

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
// pod holds more sessions than its quota (in all, or to one remote endpoint):
// one pod cannot use up the shared tables or a remote endpoint's ports.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, __u32);  // pod IPv4, network order
  __type(value, __u8);
} netdp_snat_over SEC(".maps");

// How many random ports a new session tries before it is dropped.
#define SNAT_TRIES 8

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

// TCP and UDP both start with the source and destination ports.
struct l4_ports {
  __u16 source;
  __u16 dest;
};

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

// egress_allowed decides whether the pod may send proto to dst:port (network
// order) through the egress SNAT. Never to the node itself, another pod of the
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
  if (b) bits = *b;
  ak.port = 0;
  b = bpf_map_lookup_elem(&netdp_egress_allow, &ak);
  if (b && (int)*b > bits) bits = *b;
  if (bits < 0) return 0;
  // The longest except range decides (the agent marks a range inside a hard
  // one hard too).
  struct egress_except_key ek = {.prefixlen = 32, .dst = dst};
  struct egress_except *ex = bpf_map_lookup_elem(&netdp_egress_except, &ek);
  if (ex && (ex->hard || (int)ex->bits > bits)) return 0;
  return 1;
}

// snat_alloc reserves a SNAT port for a new session in netdp_snat_rev: rk is the
// reply's key without the port (snat_port is set on success), rv the session.
// A port already reserved for the same remote endpoint is taken over only when
// its session is still in netdp_snat but moved to another port or expired. A
// reservation with no session at all is left to the agent's sweep: it may be
// one that another CPU has just made and not yet recorded in netdp_snat.
static __always_inline int snat_alloc(struct snat_rev_key *rk, struct snat_rev *rv, struct snat_cfg *sc, __u64 lo,
                                      __u64 hi, __u64 now) {
  if (lo == 0 || hi < lo) return -1;
  __u32 range = hi - lo + 1;
  __u32 start = bpf_get_prandom_u32();
  // Unrolled: as a loop, the 6.12 verifier cannot see the counter bound once
  // the compiler folds it into the port arithmetic ("infinite loop detected").
#pragma unroll
  for (int i = 0; i < SNAT_TRIES; i++) {
    rk->snat_port = bpf_htons((__u16)(lo + (start + i) % range));
    if (bpf_map_update_elem(&netdp_snat_rev, rk, rv, BPF_NOEXIST) == 0) return 0;
    struct snat_rev *old = bpf_map_lookup_elem(&netdp_snat_rev, rk);
    if (!old) continue;
    struct snat_key ok = {.pod_ip = old->pod_ip,
                          .remote_ip = rk->remote_ip,
                          .pod_port = old->pod_port,
                          .remote_port = rk->remote_port,
                          .proto = rk->proto};
    struct snat_val *ov = bpf_map_lookup_elem(&netdp_snat, &ok);
    if (!ov) continue;
    if (ov->snat_port == rk->snat_port && fresh(ov->seen, now, session_timeout(ov, rk->proto, sc))) continue;
    if (bpf_map_update_elem(&netdp_snat_rev, rk, rv, BPF_EXIST) == 0) return 0;
  }
  return -1;
}

// egress_snat lets a pod's own TCP/UDP packet out when its egress declaration
// allows the destination: SNAT pod IP:port -> node IP:port of the session
// (a new one for a pure TCP SYN or any UDP), out of the bound NIC.
static __always_inline int egress_snat(struct __sk_buff *skb, struct ethhdr *eth, struct iphdr *ip,
                                       struct l4_ports *l4, void *data_end, __u8 proto, struct l4_csum *l4c) {
  __u32 zero = 0;
  struct snat_cfg *sc = bpf_map_lookup_elem(&netdp_snat_cfg, &zero);
  struct config *cfg = get_config();
  if (!sc || sc->snat_ip == 0 || !cfg || cfg->nic_ifindex == 0) goto deny;
  __u32 pod_ip = ip->saddr, dst = ip->daddr;
  __u16 pod_port = l4->source, dport = l4->dest;
  if (!egress_allowed(pod_ip, proto, dport, dst)) goto deny;
  int pure_syn = 0, closing = 0;
  if (proto == IPPROTO_TCP) {
    // Checked again where the flags are read (see the local_out path).
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    pure_syn = th->syn && !th->ack;
    closing = th->fin || th->rst;
  }
  __u64 now = bpf_ktime_get_coarse_ns();
  __u32 snat_ip = sc->snat_ip;
  // Kept across helper calls, so spilled: the compiler reuses stack slots, and
  // a 32-bit spill over a slot that held a pointer is refused without
  // CAP_PERFMON ("attempt to corrupt spilled pointer on stack", seen on 6.12).
  // opaque64 hides that the upper bits are zero, so the spill stays 64-bit.
  __u64 lo = sc->port_lo, hi = sc->port_hi;
  __u64 nic = cfg->nic_ifindex;
  opaque64(lo);
  opaque64(hi);
  opaque64(nic);
  struct snat_key fk = {.pod_ip = pod_ip, .remote_ip = dst, .pod_port = pod_port, .remote_port = dport, .proto = proto};
  struct snat_rev_key rk = {.remote_ip = dst, .snat_ip = snat_ip, .remote_port = dport, .proto = proto};
  __u16 snat_port = 0;  // network order; never 0 once chosen (port_lo >= 1)
  struct snat_val *fv = bpf_map_lookup_elem(&netdp_snat, &fk);
  if (fv && fresh(fv->seen, now, session_timeout(fv, proto, sc))) {
    rk.snat_port = fv->snat_port;
    struct snat_rev *rv = bpf_map_lookup_elem(&netdp_snat_rev, &rk);
    // The port is still this session's (a taken-over reservation, or a pod
    // made again on another veth, gets a new session).
    if (rv && rv->pod_ip == pod_ip && rv->pod_port == pod_port && rv->ifindex == skb->ifindex) {
      snat_port = fv->snat_port;
      if (now - fv->seen > FLOW_REFRESH_NS) fv->seen = now;
      // A pure SYN on a closing session is a new connection on the same
      // 4-tuple: it waits for its own reply again.
      if (pure_syn && fv->state == SNAT_CLOSING) fv->state = SNAT_NEW;
      if (closing && fv->state != SNAT_CLOSING) fv->state = SNAT_CLOSING;
    }
  }
  if (!snat_port) {
    // TCP opens a session only with the handshake's first segment: a stray
    // segment (after its session expired) reserves no port.
    if (proto == IPPROTO_TCP && !pure_syn) goto deny;
    if (bpf_map_lookup_elem(&netdp_snat_over, &pod_ip)) {
      count(C_OUT_EGRESS_FULL);
      return TC_ACT_SHOT;
    }
    struct snat_rev rv = {.pod_ip = pod_ip, .ifindex = skb->ifindex, .pod_port = pod_port};
    __builtin_memcpy(rv.pod_mac, eth->h_source, ETH_ALEN);
    __builtin_memcpy(rv.host_mac, eth->h_dest, ETH_ALEN);
    if (snat_alloc(&rk, &rv, sc, lo, hi, now)) {
      count(C_OUT_EGRESS_FULL);
      return TC_ACT_SHOT;
    }
    snat_port = rk.snat_port;
    struct snat_val nv = {.seen = now, .snat_port = snat_port, .state = SNAT_NEW};
    if (bpf_map_update_elem(&netdp_snat, &fk, &nv, BPF_ANY)) {
      // netdp_snat is full: give the port back.
      bpf_map_delete_elem(&netdp_snat_rev, &rk);
      count(C_OUT_EGRESS_FULL);
      return TC_ACT_SHOT;
    }
  }

  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, pod_ip, snat_ip, sizeof(snat_ip))) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, pod_ip, snat_ip, l4c->flags)) goto err;
  if (bpf_l4_csum_replace(skb, l4c->off, pod_port, snat_port, port_csum_flags(l4c))) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_SADDR, &snat_ip, sizeof(snat_ip), 0)) goto err;
  if (bpf_skb_store_bytes(skb, L4_OFF_SPORT, &snat_port, sizeof(snat_port), 0)) goto err;
  count(C_OUT_EGRESS);
  return bpf_redirect_neigh(nic, NULL, 0, 0);
err:
  count(C_OUT_ERR);
  return TC_ACT_SHOT;
deny:
  count(C_OUT_DENIED);
  return TC_ACT_SHOT;
}

// ingress_snat_reply returns a reply to an egress session to its pod: TCP/UDP
// to the SNAT address and a port of the SNAT range that netdp_snat_rev reserves
// for this remote endpoint, while the session is live and the pod's declaration
// still allows the remote. Anything else is the node's own traffic (TC_ACT_OK).
static __always_inline int ingress_snat_reply(struct __sk_buff *skb, struct iphdr *ip, void *data_end) {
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
  struct snat_key fk = {
      .pod_ip = rv->pod_ip, .remote_ip = ip->saddr, .pod_port = rv->pod_port, .remote_port = l4->source, .proto = proto};
  struct snat_val *fv = bpf_map_lookup_elem(&netdp_snat, &fk);
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &rv->pod_ip);
  if (!fv || fv->snat_port != l4->dest || !fresh(fv->seen, bpf_ktime_get_coarse_ns(), session_timeout(fv, proto, sc)) ||
      !veth || *veth != rv->ifindex || !egress_allowed(rv->pod_ip, proto, l4->source, ip->saddr)) {
    count(C_IN_EGRESS_STALE);
    return TC_ACT_OK;
  }
  if (closing) {
    if (fv->state != SNAT_CLOSING) fv->state = SNAT_CLOSING;
  } else if (fv->state == SNAT_NEW) {
    fv->state = SNAT_REPLIED;
  }
  __u32 snat_ip = ip->daddr, pod_ip = rv->pod_ip;
  __u64 ifindex = rv->ifindex;
  opaque64(ifindex);  // spilled across the helpers: keep it 64-bit (see egress_snat)
  __u16 snat_port = l4->dest, pod_port = rv->pod_port;
  __u8 macs[2 * ETH_ALEN];
  __builtin_memcpy(macs, rv->pod_mac, ETH_ALEN);
  __builtin_memcpy(macs + ETH_ALEN, rv->host_mac, ETH_ALEN);

  if (bpf_l3_csum_replace(skb, IP_OFF_CSUM, snat_ip, pod_ip, sizeof(pod_ip))) goto err;
  if (bpf_l4_csum_replace(skb, l4c.off, snat_ip, pod_ip, l4c.flags)) goto err;
  if (bpf_l4_csum_replace(skb, l4c.off, snat_port, pod_port, port_csum_flags(&l4c))) goto err;
  if (bpf_skb_store_bytes(skb, IP_OFF_DADDR, &pod_ip, sizeof(pod_ip), 0)) goto err;
  if (bpf_skb_store_bytes(skb, L4_OFF_DPORT, &pod_port, sizeof(pod_port), 0)) goto err;
  if (bpf_skb_store_bytes(skb, ETH_OFF_DST, macs, sizeof(macs), 0)) goto err;
  count(C_IN_EGRESS);
  return bpf_redirect_peer(ifindex, 0);
err:
  count(C_IN_ERR);
  return TC_ACT_SHOT;
}

SEC("tc")
int netdp_ingress(struct __sk_buff *skb) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  struct ethhdr *eth = data;
  struct iphdr *outer = (void *)(eth + 1);
  struct iphdr *inner = (void *)(outer + 1);
  if ((void *)(outer + 1) > data_end) return TC_ACT_OK;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;
  if (!plain_ipv4(outer)) return TC_ACT_OK;
  if (outer->protocol != IPPROTO_IPIP) return ingress_snat_reply(skb, outer, data_end);
  if ((void *)(inner + 1) > data_end) return TC_ACT_OK;

  if (!bpf_map_lookup_elem(&netdp_lb_srcs, &outer->saddr)) {
    count(C_IN_NOT_LB_SRC);
    return TC_ACT_OK;
  }
  struct config *cfg = get_config();
  if (!cfg || cfg->vip == 0) return TC_ACT_OK;
  if (!plain_ipv4(inner) || inner->daddr != cfg->vip) return TC_ACT_OK;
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
  __u32 vip = cfg->vip;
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

  // Record the flow so the pod may answer this client. An existing entry is
  // refreshed in place, and only once per FLOW_REFRESH_NS, so a busy flow does
  // not write the map on every packet.
  __u64 now = bpf_ktime_get_coarse_ns();
  __u64 *seen;
  if (pure_syn) {
    seen = bpf_map_lookup_elem(&netdp_flows_syn, &fk);
    if (!seen)
      bpf_map_update_elem(&netdp_flows_syn, &fk, &now, BPF_ANY);
    else if (now - *seen > FLOW_REFRESH_NS)
      *seen = now;
  } else {
    seen = bpf_map_lookup_elem(&netdp_flows, &fk);
    if (!seen)
      bpf_map_update_elem(&netdp_flows, &fk, &now, BPF_ANY);
    else if (now - *seen > FLOW_REFRESH_NS)
      *seen = now;
  }

  count(C_IN_STEERED);
  return bpf_redirect_peer(ifindex, 0);
err:
  count(C_IN_ERR);
  return TC_ACT_SHOT;
}

SEC("tc")
int netdp_egress(struct __sk_buff *skb) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  struct ethhdr *eth = data;
  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(eth + 1) > data_end) goto deny;
  if (eth->h_proto == bpf_htons(ETH_P_ARP)) return TC_ACT_OK;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) goto deny;
  if ((void *)(ip + 1) > data_end) goto deny;
  if (!plain_ipv4(ip)) goto deny;
  // The source must be the pod of this veth (skb->ifindex: the device this
  // program runs on). Without this, a pod with CAP_NET_RAW could put another
  // pod's IP in the source and pass that pod's port and flow checks.
  __u32 *veth = bpf_map_lookup_elem(&netdp_pod_veth, &ip->saddr);
  if (!veth || *veth != skb->ifindex) goto deny;
  __u8 proto = ip->protocol;
  struct l4_csum l4c;
  struct l4_ports *l4 = l4_header(ip + 1, data_end, proto, &l4c);
  if (!l4) goto deny;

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
    return egress_snat(skb, eth, ip, l4, data_end, proto, &l4c);
  }
  __u64 timeout = 0;
  __u32 zero = 0;
  struct flow_cfg *fc = bpf_map_lookup_elem(&netdp_flow_cfg, &zero);
  if (proto == IPPROTO_TCP) {
    // A pure SYN is never a reply. Re-check the TCP header where the flags are
    // read, for the same reason as on the local_out path above.
    struct tcphdr *th = (struct tcphdr *)l4;
    if ((void *)(th + 1) > data_end) goto deny;
    if (th->syn && !th->ack) goto deny;
    if (fc) timeout = fc->tcp_timeout_ns;
  } else if (fc) {
    timeout = fc->udp_timeout_ns;
  }
  // Only to a client the ingress steered into this pod, recently enough.
  struct flow_key fk = {
      .client_ip = ip->daddr, .pod_ip = ip->saddr, .client_port = l4->dest, .port = l4->source, .proto = proto};
  __u64 *seen = bpf_map_lookup_elem(&netdp_flows, &fk);
  // A handshake in progress (the SYN-ACK, or TCP Fast Open data before the
  // client's ACK) is answered from the half-open table.
  if (!seen && proto == IPPROTO_TCP) seen = bpf_map_lookup_elem(&netdp_flows_syn, &fk);
  // Signed: a flow refreshed on another CPU a moment "after" now is fresh.
  if (!seen || (__s64)(bpf_ktime_get_coarse_ns() - *seen) >= (__s64)timeout) {
    count(C_OUT_NO_FLOW);
    return TC_ACT_SHOT;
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
  count(C_OUT_ERR);
  return TC_ACT_SHOT;
deny:
  count(C_OUT_DENIED);
  return TC_ACT_SHOT;
}

char _license[] SEC("license") = "GPL";
