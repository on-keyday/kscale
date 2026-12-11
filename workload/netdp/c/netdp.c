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
//       (notes/ai/2026_12_05_container_local_ports_design.md).
//
// The NAT is stateless: (proto, port) maps 1:1 to one pod, so no conntrack.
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

SEC("tc")
int netdp_ingress(struct __sk_buff *skb) {
  void *data = (void *)(long)skb->data;
  void *data_end = (void *)(long)skb->data_end;

  struct ethhdr *eth = data;
  struct iphdr *outer = (void *)(eth + 1);
  struct iphdr *inner = (void *)(outer + 1);
  if ((void *)(inner + 1) > data_end) return TC_ACT_OK;
  if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;
  if (!plain_ipv4(outer) || outer->protocol != IPPROTO_IPIP) return TC_ACT_OK;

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
    goto deny;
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
