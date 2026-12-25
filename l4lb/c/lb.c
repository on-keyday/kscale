// Kernel uapi, libbpf and clang's own stdbool.h / stddef.h only, no glibc: see
// the Makefile. lb.h comes first: it defines uint8_t and the other fixed-width
// types.
#include "lb.h"
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/icmpv6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define htons(x) bpf_htons(x)
#define ntohs(x) bpf_ntohs(x)
#define htonl(x) bpf_htonl(x)
#define ntohl(x) bpf_ntohl(x)

// What glibc's headers used to give: the IPv4 fragment field (RFC 791), the
// IPv6 version nibble (RFC 8200), and the TCP flags byte and the four bits in
// front of it (RFC 9293), read as bytes. linux/ipv6.h and linux/tcp.h have them
// only as bitfields, and how linux/tcp.h splits the four bits differs between
// versions (res1:4, later ae:1 + res1:3).
#define IP_DF             0x4000
#define IP_MF             0x2000
#define IP_OFFMASK        0x1fff
#define IPV6_VERSION      0x60
#define IPV6_VERSION_MASK 0xf0
#define IPV6_VFC(ip6)     (*(const uint8_t*)(ip6))
#define TCP_X2(tcp)       (((const uint8_t*)(tcp))[12] & 0x0f)
#define TCP_FLAGS(tcp)    (((const uint8_t*)(tcp))[13])
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20
// glibc's ENOTSUP is EOPNOTSUPP; the uapi has only the latter.
#define ENOTSUP EOPNOTSUPP

// The ICMPv4 header (RFC 792), laid out as linux/icmp.h's struct icmphdr.
// linux/icmp.h itself is not included: it includes linux/if.h, which includes
// glibc's sys/socket.h.
struct icmphdr {
  uint8_t type;
  uint8_t code;
  uint16_t checksum;
  union {
    struct {
      uint16_t id;
      uint16_t sequence;
    } echo;
    uint32_t gateway;
    struct {
      uint16_t unused;
      uint16_t mtu;
    } frag;
  } un;
};
#define ICMP_ECHOREPLY    0
#define ICMP_DEST_UNREACH 3
#define ICMP_ECHO         8
#define ICMP_FRAG_NEEDED  4

// The Neighbor Discovery types (RFC 4861); linux/icmpv6.h has them only for the
// kernel itself.
#define NDISC_NEIGHBOUR_SOLICITATION  135
#define NDISC_NEIGHBOUR_ADVERTISEMENT 136

#define PACKED __attribute__((__packed__))
#define ALIGN8 __attribute__((aligned(8)))

#define ENABLE_XDPCAP
#include "xdpcap.h"

// We use clang built-in memcpy, but need a function signature to provoke it.
void* memcpy(void*, const void*, unsigned long);
void* memset(void*, int, unsigned long);

#define DEBUG_LB_MAIN 1

// clang-format off
struct stat_counters { /* go:Add,String */
  uint64_t rx_hook_call_count; // HELP Number of times the XDP hook is called.
  uint64_t rx_byte_total; // HELP Total number of bytes received. (including not handled)
  uint64_t rx_packet_total; // HELP Number of packets received against known VIPs.
  uint64_t rx_total_size; // HELP Total size of packets received against known VIPs.

  uint64_t too_short_packet_total; // HELP Number of packets too short for the headers they need: dropped when sent to a VIP, passed to the kernel when cut before the end of the IP header.
  uint64_t non_ipv4_packet_total; // HELP Number of packets passed to the kernel because their IP header does not say version 4.
  uint64_t non_ipv6_packet_total; // HELP Number of packets passed to the kernel because their IP header does not say version 6.
  uint64_t ip_option_packet_total; // HELP Number of packets to the IPv4 VIP dropped because their IP header has options. (not supported)
  uint64_t non_supported_proto_packet_total; // HELP Number of packets whose protocol is not balanced: dropped when sent to a VIP (IPv6 extension headers and fragments included), passed to the kernel when not IP.
  uint64_t arp_packet_total; // HELP Number of ARP packets received.
  uint64_t no_vip_match_total; // HELP Number of packets passed to the kernel because their dest IP address is not a VIP.
  uint64_t failed_adjust_head_total; // HELP Number of xdp_adjust_head failures.
  uint64_t failed_adjust_tail_total; // HELP Number of xdp_adjust_tail failures.
  uint64_t tcp_packet_total; // HELP Number of TCP packets received.
  uint64_t mtu_exceeded_total; // HELP Number of packets dropped due to MTU exceeded.
  uint64_t tcp_no_dest_entry_total; // HELP Number of packets dropped due to no backend available.
  uint64_t tcp_syn_packet_total; // HELP Number of TCP SYN packets received.
  uint64_t tcp_synack_packet_total; // HELP Number of TCP SYN-ACK packets received.
  uint64_t tcp_rst_packet_total; // HELP Number of TCP RST packets received.
  uint64_t tcp_ack_packet_total; // HELP Number of TCP ACK packets received.
  uint64_t tcp_fin_packet_total; // HELP Number of TCP FIN packets received.
  uint64_t tcp_urg_packet_total; // HELP Number of TCP URG packets received.
  uint64_t tcp_psh_packet_total; // HELP Number of TCP PSH packets received.
  uint64_t tcp_ece_packet_total; // HELP Number of TCP ECE packets received.
  uint64_t tcp_cwr_packet_total; // HELP Number of TCP CWR packets received.
  uint64_t tcp_other_flag_packet_total; // HELP Number of TCP packets received with other flags.
  uint64_t tcp_no_flag_packet_total; // HELP Number of TCP packets received without any flags.
  uint64_t udp_packet_total; // HELP Number of UDP packets received.  

  uint64_t quiclb_no_dest_port_match_total; // HELP Number of UDP packets to a VIP dropped because their port has no route and is not the QUIC port, if one is set.
  uint64_t quiclb_short_packet_total; // HELP Number of QUIC-LB short packets received.
  uint64_t quiclb_long_packet_total; // HELP Number of QUIC-LB long packets received.
  uint64_t quiclb_initial_routing_packet_total; // HELP Number of QUIC-LB initial routing packets received.
  uint64_t quiclb_too_short_long_packet_total; // HELP Number of QUIC-LB short-long packets received.
  uint64_t quiclb_no_connection_id_total; // HELP Number of QUIC-LB packets received without connection ID.
  uint64_t quiclb_no_dest_entry_total; // HELP Number of QUIC-LB packets received without destination entry.
  uint64_t quiclb_invalid_crypto_context_total; // HELP Number of QUIC-LB packets received with invalid crypto context.
  uint64_t quiclb_encrypt_success_call_total; // HELP Number of QUIC-LB packets that called bpf_crypto_encrypt.
  uint64_t quiclb_decrypt_success_call_total; // HELP Number of QUIC-LB packets that called bpf_crypto_decrypt.
  uint64_t quiclb_connid_cache_hit_total; // HELP Number of QUIC-LB connection ID cache hits.
  uint64_t quiclb_version_negotiation_total; // HELP Number of QUIC-LB version negotiation packets received.
  uint64_t quiclb_version_1_total; // HELP Number of QUIC-LB version 1 packets received.
  uint64_t quiclb_version_2_total; // HELP Number of QUIC-LB version 2 packets received.
  uint64_t quiclb_other_version_total; // HELP Number of QUIC-LB packets received with other versions.
  uint64_t quiclb_initial_packet_total; // HELP Number of QUIC-LB initial packets received.
  uint64_t quiclb_zero_rtt_packet_total; // HELP Number of QUIC-LB 0-RTT packets received.
  uint64_t quiclb_handshake_packet_total; // HELP Number of QUIC-LB handshake packets received.
  uint64_t quiclb_retry_packet_total; // HELP Number of QUIC-LB retry packets received. (this may bug or attack)

  uint64_t buggy_dest_ip_zero_total; // HELP Number of packets for a destination entry with IP address 0, which are dropped: the port is closed (a source policy that this object cannot check), or it is a bug.
  uint64_t icmp_echo_reply_total; // HELP Number of ICMP (v4 and v6) echo replies sent for VIP-destined echo requests.
  uint64_t icmp_dropped_total; // HELP Number of VIP-destined ICMP (v4 and v6) packets dropped (echo requests when reply mode is off, plus every other ICMP to the VIP except the Fragmentation Needed / Packet Too Big passed on to a destination and IPv6 neighbor discovery).
  uint64_t port_route_forward_total; // HELP Number of VIP-destined packets forwarded by a port route (port_route_map) instead of the consistent hash / QUIC-LB.
  uint64_t src_block_drop_total; // HELP Number of VIP-destined packets dropped because their source is in a declared source block (source_block_map).
} ALIGN8;
// clang-format on

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, struct stat_counters);
} stat_counters_map SEC(".maps");

// lb_config contains the global configuration of the load balancer, which is
// universal to all flows that it handles.
struct lb_config { /* go: */
  uint32_t vip_address; // 0: no IPv4 VIP
  uint32_t num_dests;
  uint16_t mtu;
  uint16_t quic_dest_port;
  uint32_t flags;
  uint32_t server_id_hash_key; 
  uint8_t vipv6_address[16]; // all zero: no IPv6 VIP
} PACKED;

#define LB_CONFIG_FLAG_CONNID_CACHE_ENABLED (1 << 0)
#define LB_CONFIG_FLAG_XDP_DISABLED (1 << 1)
// When set, VIP-destined ICMPv4 echo requests are answered in-XDP (echo reply,
// XDP_TX). When clear, they are dropped (the VIP is not kernel-assigned, so
// passing them up just wastes a round-trip for the same no-response).
#define LB_CONFIG_FLAG_ICMP_ECHO_REPLY (1 << 2)
// When set, the port filter is enforced on the IPv4 (resp. IPv6) VIP: a
// VIP-destined TCP/UDP packet whose (VIP, proto, port) has no port_route_map
// entry (neither a route nor PORT_ROUTE_ACTION_ALLOW) is dropped and counted in
// port_filter_drop_map. When clear, every port is balanced as before. An object
// built before these bits ignores them (and the ALLOW entries): every port is
// forwarded.
#define LB_CONFIG_FLAG_PORT_FILTER_V4 (1 << 3)
#define LB_CONFIG_FLAG_PORT_FILTER_V6 (1 << 4)
// LB_CONFIG_FLAG_ICMP_ECHO_REPLY for ICMPv6 echo requests to the IPv6 VIP. An
// object built before this bit ignores it and passes all ICMPv6 to the kernel.
#define LB_CONFIG_FLAG_ICMP_ECHO_REPLY_V6 (1 << 5)

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, struct lb_config);
} lb_config_map SEC(".maps");

// destination_entry carries a info that is needed to construct an encap packet
// to the destination.
struct destination_entry {
  uint32_t ip_address;
  uint8_t mac_address[ETH_ALEN];
  uint32_t hash_key; // hash key for consistent hashing
} PACKED;

#define DESTINATIONS_SIZE 255 /* go: */

// destinations_map is a map that contains the destination_entry for each
// destination that the load balancer can send packets to.
// `destinations_map[0]` is a special entry that contains the info for filling
// the source header fields.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, (DESTINATIONS_SIZE + 1));
  __type(key, uint32_t);
  __type(value, struct destination_entry);
} destinations_map SEC(".maps");

// port_route_map pins VIP-destined traffic for one (VIP, proto, port) to one
// node, or spreads it over a small pool of nodes, bypassing the consistent hash
// (TCP) and QUIC-LB (UDP). Programmed from the l4_route resource (B6: a service
// that lives on some nodes, not on every popcache backend). The key carries the
// VIP so the same table serves several VIPs later (B8); an IPv4 VIP is stored
// v4-mapped (::ffff:a.b.c.d). The value is an action plus the pool's members,
// each laid out exactly like destination_entry, so the chosen member is used as
// the encap destination as is.
//
// The same table is the port filter (B7): PORT_ROUTE_ACTION_ALLOW marks a
// (VIP, proto, port) as declared but balanced as usual (consistent hash /
// QUIC-LB; no members). While the VIP's LB_CONFIG_FLAG_PORT_FILTER_* bit is
// set, a packet whose (VIP, proto, port) has no entry is dropped; a FORWARD
// entry allows its port by itself. An object that predates ALLOW treats it as
// "no route" (the action is not FORWARD) and balances the port, as before.
#define PORT_ROUTE_ACTION_FORWARD 1 /* go: */
#define PORT_ROUTE_ACTION_ALLOW 2 /* go: */
#define PORT_ROUTE_MAP_SIZE 256 /* go: */
// The most nodes one (VIP, proto, port) can spread over. Every packet of a pool
// hashes once per member (pick_pool_member), so this bounds the per-packet work
// as well as the value size.
#define PORT_ROUTE_POOL_MAX 16 /* go: */

struct port_route_key { /* go: */
  uint8_t vip[16];
  uint16_t port; // network byte order
  uint8_t proto; // IPPROTO_TCP / IPPROTO_UDP
  uint8_t pad; // always 0 (part of the hash key)
} PACKED;

// Packed (members are destination_entry, packed), so it is not a go: struct:
// Go's layout would pad mac_address. l4lbdrv marshals it by hand
// (portRouteValue), against PORT_ROUTE_VALUE_SIZE.
//
// members[0, num_members) are the pool, sorted by l4lbdrv (hash_key, then
// address) so every l4lb front holds the same order; hash_key is the member's
// rendezvous key (l4lbdrv poolMemberKey, derived from its address). Unused
// members are zero.
#define PORT_ROUTE_VALUE_SIZE 232 /* go: */
struct port_route_value {
  uint32_t action;
  uint32_t num_members; // 1..PORT_ROUTE_POOL_MAX
  struct destination_entry members[PORT_ROUTE_POOL_MAX];
} PACKED;

_Static_assert(sizeof(struct destination_entry) == 14, "destination_entry size is mirrored in l4lbdrv (DestinationEntrySize)");
_Static_assert(sizeof(struct port_route_value) == PORT_ROUTE_VALUE_SIZE, "port_route_value size is mirrored in l4lbdrv");
_Static_assert(__builtin_offsetof(struct port_route_value, num_members) == 4, "port_route_value layout is mirrored in l4lbdrv (portRouteValue)");
_Static_assert(__builtin_offsetof(struct port_route_value, members) == 8, "port_route_value layout is mirrored in l4lbdrv (portRouteValue)");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, PORT_ROUTE_MAP_SIZE);
  __type(key, struct port_route_key);
  __type(value, struct port_route_value);
} port_route_map SEC(".maps");

// port_filter_drop_map counts the packets the port filter dropped: slot
// PORT_FILTER_DROP_TCP / PORT_FILTER_DROP_UDP (per CPU). It is a map of its
// own, not a stat_counters field, so stat_counters keeps the layout an older
// agent checks; l4lbdrv also uses its presence to tell an object that enforces
// the filter from one that predates it.
#define PORT_FILTER_DROP_TCP 0 /* go: */
#define PORT_FILTER_DROP_UDP 1 /* go: */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 2);
  __type(key, uint32_t);
  __type(value, __u64);
} port_filter_drop_map SEC(".maps");

__always_inline void count_port_filter_drop(uint8_t proto) {
  uint32_t slot = proto == IPPROTO_UDP ? PORT_FILTER_DROP_UDP : PORT_FILTER_DROP_TCP;
  __u64* n = bpf_map_lookup_elem(&port_filter_drop_map, &slot);
  if (n) {
    *n += 1; // per-CPU slot
  }
}

// frag_needed_map counts the path MTU errors to the VIP, ICMPv4 Fragmentation
// Needed and ICMPv6 Packet Too Big together (per CPU): slot FRAG_NEEDED_FORWARDED,
// sent on to the destination its connection is balanced to (frag_needed_dest,
// packet_too_big_dest); slot FRAG_NEEDED_DROPPED, dropped (also counted in
// icmp_dropped_total). A map of its own for the same reason as
// port_filter_drop_map.
#define FRAG_NEEDED_FORWARDED 0 /* go: */
#define FRAG_NEEDED_DROPPED 1 /* go: */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 2);
  __type(key, uint32_t);
  __type(value, __u64);
} frag_needed_map SEC(".maps");

// path_probe_tag_map holds the tag of this node's path probes (l4lb/pathprobe): the
// first bytes of the data of each echo request, which the reply repeats. The agent draws
// it at random when it starts; zero: no probes.
#define PATH_PROBE_TAG_SIZE 8 /* go: */
struct path_probe_tag {
  uint32_t word[2];
};
_Static_assert(sizeof(struct path_probe_tag) == PATH_PROBE_TAG_SIZE, "l4lbdrv writes the tag as bytes");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, struct path_probe_tag);
} path_probe_tag_map SEC(".maps");

// path_probe_reply_map counts the answers to the path probes (one slot, per CPU). A map
// of its own for the same reason as port_filter_drop_map.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, __u64);
} path_probe_reply_map SEC(".maps");

__always_inline void count_frag_needed(uint32_t slot) {
  __u64* n = bpf_map_lookup_elem(&frag_needed_map, &slot);
  if (n) {
    *n += 1; // per-CPU slot
  }
}

// port_filter_enforced reports whether the port filter is on for the VIP of
// this packet's family.
__always_inline bool port_filter_enforced(const struct lb_config* config, bool is_v6) {
  return (config->flags & (is_v6 ? LB_CONFIG_FLAG_PORT_FILTER_V6 : LB_CONFIG_FLAG_PORT_FILTER_V4)) != 0;
}

// source_block_map drops VIP-destined packets by source prefix (the
// source_block resource): a longest-prefix match on the source address, IPv4
// stored v4-mapped (::ffff:a.b.c.d, prefixlen 96 + bits) so one trie and one
// lookup serve both families. An entry drops until its deadline, a
// bpf_ktime_get_ns() value (CLOCK_MONOTONIC) l4lbdrv computes from the
// declaration's wall-clock expiry when it programs the entry: the expiry holds
// even if the control plane can no longer reach this node to remove it. Each
// entry owns one slot of source_block_dropped_map (index), the per-CPU count of
// packets it dropped. The control plane refuses overlapping declarations, so an
// address matches at most one entry and an expired entry never hides a live
// wider one.
#define SOURCE_BLOCK_MAP_SIZE 1024 /* go: */

struct source_block_key { /* go: */
  uint32_t prefixlen; // host order: the leading bits of addr that must match
  uint8_t addr[16];   // network order; IPv4 as ::ffff:a.b.c.d
};

struct source_block_value { /* go: */
  uint64_t expires_mono_ns; // drops while bpf_ktime_get_ns() is below it
  uint32_t index;           // slot in source_block_dropped_map
  uint32_t pad;             // always 0
};

_Static_assert(sizeof(struct source_block_key) == 20, "source_block_key is mirrored in l4lbdrv");
_Static_assert(sizeof(struct source_block_value) == 16, "source_block_value is mirrored in l4lbdrv");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, SOURCE_BLOCK_MAP_SIZE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct source_block_key);
  __type(value, struct source_block_value);
} source_block_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, SOURCE_BLOCK_MAP_SIZE);
  __type(key, uint32_t);
  __type(value, __u64);
} source_block_dropped_map SEC(".maps");

// source_blocked reports whether a live source_block_map entry covers the
// source address, and counts the packet against it (and in
// src_block_drop_total) when it does.
__always_inline bool source_blocked(const uint8_t* src_addr, bool src_is_v6, struct stat_counters* c) {
  struct source_block_key key = {};
  key.prefixlen = 128;
  if (src_is_v6) {
    __builtin_memcpy(key.addr, src_addr, 16);
  } else {
    key.addr[10] = 0xff;
    key.addr[11] = 0xff;
    __builtin_memcpy(&key.addr[12], src_addr, 4);
  }
  struct source_block_value* v = bpf_map_lookup_elem(&source_block_map, &key);
  if (!v) {
    return false;
  }
  if (bpf_ktime_get_ns() >= v->expires_mono_ns) {
    return false; // expired: l4lbdrv or the control plane removes it later
  }
  uint32_t index = v->index;
  __u64* dropped = bpf_map_lookup_elem(&source_block_dropped_map, &index);
  if (dropped) {
    *dropped += 1; // per-CPU slot
  }
  ++c->src_block_drop_total;
  return true;
}

// source_policy_map holds the source policies (the allow_sources / deny_sources of an
// l4_route): which source addresses may send to a (proto, port) of the VIPs. A
// longest-prefix match on (policy id, family, source address); the value is the
// verdict. l4lbdrv compiles each policy so that the longest match alone gives it (an
// allowed prefix inside a denied one is left out), and always writes the two /0
// entries, the verdict for the rest of each family. So an address that matches nothing
// belongs to a policy that is being removed, and is dropped.
//
// The family is part of the key instead of storing IPv4 v4-mapped as source_block_map
// does: here ::/0 can be declared, and must not cover IPv4.
//
// source_policy_ports_map has the id of each (proto, port)'s policy, 0 for none. It is
// an array over all ports, not a field of port_route_map's values: a hash map reuses
// the memory of a replaced entry for the next update without waiting for the programs
// that still read it, so a packet could get another port's policy, or miss the entry.
// That sends a packet to a wrong node; here it would let a denied source in.
//
// A changed policy gets a new id: l4lbdrv writes its entries, then the port's id, then
// deletes the old id's entries, shortest prefix first. A packet that still has the old
// id then may be dropped, but is not let in unless the old policy lets it in.
//
// The source address is what the packet says. Over UDP anybody can forge an allowed
// one; this is no substitute for authentication.
#define SOURCE_POLICY_MAP_SIZE 8192 /* go: */
#define SOURCE_POLICY_ALLOW 1 /* go: */
#define SOURCE_POLICY_DENY 2 /* go: */
#define SOURCE_POLICY_FAMILY_V4 4 /* go: */
#define SOURCE_POLICY_FAMILY_V6 6 /* go: */

// Not a go: struct, for the reason given at quic_long_key; l4lbdrv mirrors it by hand
// (sourcePolicyKey).
struct source_policy_key {
  uint32_t prefixlen; // host order: 32 (scope, always matched whole) + the prefix length
  uint32_t scope;     // policy id << 8 | SOURCE_POLICY_FAMILY_*
  uint8_t addr[16];   // network order; IPv4 in the first 4 bytes, the rest 0
};

_Static_assert(sizeof(struct source_policy_key) == 24, "source_policy_key is mirrored in l4lbdrv");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, SOURCE_POLICY_MAP_SIZE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct source_policy_key);
  __type(value, uint32_t);
} source_policy_map SEC(".maps");

#define SOURCE_POLICY_PORTS_MAP_SIZE 131072 /* go: */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, SOURCE_POLICY_PORTS_MAP_SIZE); // the port, + 65536 for UDP
  __type(key, uint32_t);
  __type(value, uint32_t);
} source_policy_ports_map SEC(".maps");

// source_policy_drop_map counts the packets a source policy dropped: slot
// SOURCE_POLICY_DROP_TCP / SOURCE_POLICY_DROP_UDP (per CPU). A map of its own for
// the same reason as port_filter_drop_map.
#define SOURCE_POLICY_DROP_TCP 0 /* go: */
#define SOURCE_POLICY_DROP_UDP 1 /* go: */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 2);
  __type(key, uint32_t);
  __type(value, __u64);
} source_policy_drop_map SEC(".maps");

__always_inline void count_source_policy_drop(uint8_t proto) {
  uint32_t slot = proto == IPPROTO_UDP ? SOURCE_POLICY_DROP_UDP : SOURCE_POLICY_DROP_TCP;
  __u64* n = bpf_map_lookup_elem(&source_policy_drop_map, &slot);
  if (n) {
    *n += 1; // per-CPU slot
  }
}

// source_policy_of returns the id of the port's source policy, 0 for none.
__always_inline uint32_t source_policy_of(uint8_t proto, uint16_t port_be) {
  uint32_t slot = ntohs(port_be) + (proto == IPPROTO_UDP ? 65536 : 0);
  uint32_t* id = bpf_map_lookup_elem(&source_policy_ports_map, &slot);
  return id ? *(volatile uint32_t*)id : 0;
}

// source_admitted reports whether the policy lets the source address in (always,
// without a policy).
__always_inline bool source_admitted(uint32_t policy, const uint8_t* src_addr, bool src_is_v6) {
  if (policy == 0) {
    return true;
  }
  struct source_policy_key key = {};
  if (src_is_v6) {
    key.prefixlen = 32 + 128;
    key.scope = (policy << 8) | SOURCE_POLICY_FAMILY_V6;
    __builtin_memcpy(key.addr, src_addr, 16);
  } else {
    key.prefixlen = 32 + 32;
    key.scope = (policy << 8) | SOURCE_POLICY_FAMILY_V4;
    __builtin_memcpy(key.addr, src_addr, 4);
  }
  uint32_t* verdict = bpf_map_lookup_elem(&source_policy_map, &key);
  return verdict && *verdict == SOURCE_POLICY_ALLOW;
}

// mix32 is the MurmurHash3 32-bit finalizer: a bijection with full avalanche,
// so mix32(flow ^ key) for different keys behaves like independent hashes.
// Mirrored in l4lbdrv (mix32).
__always_inline uint32_t mix32(uint32_t h) {
  h ^= h >> 16;
  h *= 0x85ebca6bU;
  h ^= h >> 13;
  h *= 0xc2b2ae35U;
  h ^= h >> 16;
  return h;
}

// pool_flow_hash identifies a flow to a port-route pool: FNV-1a over the source
// address (16 bytes, IPv4 v4-mapped), the source port as on the wire, and the
// routing salt (lb_config.server_id_hash_key, big-endian) — the same salt on
// every l4lb front, so every front picks the same member for a new flow without
// sharing state (what a front pinned in pool_flow_map is its own). The destination (VIP, proto, port) is the pool's key, so it
// adds nothing. Mirrored in l4lbdrv's tests (poolFlowHash).
__always_inline uint32_t pool_flow_hash(const struct lb_config* config, const uint8_t* src_addr, bool src_is_v6, uint16_t src_port_be) {
  uint8_t buf[16 + 2 + 4] = {};
  if (src_is_v6) {
    __builtin_memcpy(buf, src_addr, 16);
  } else {
    buf[10] = 0xff;
    buf[11] = 0xff;
    __builtin_memcpy(&buf[12], src_addr, 4);
  }
  __builtin_memcpy(&buf[16], &src_port_be, 2);
  buf[18] = (config->server_id_hash_key >> 24) & 0xff;
  buf[19] = (config->server_id_hash_key >> 16) & 0xff;
  buf[20] = (config->server_id_hash_key >> 8) & 0xff;
  buf[21] = config->server_id_hash_key & 0xff;
  uint32_t h = 2166136261U; // FNV-1a 32-bit offset basis
  for (int i = 0; i < (int)sizeof(buf); ++i) {
    h ^= buf[i];
    h *= 16777619U; // FNV-1a 32-bit prime
  }
  return h;
}

// pick_pool_member chooses the flow's member by rendezvous (highest random
// weight) hashing: every member scores mix32(flow ^ hash_key) and the highest
// wins, the first in array order on a tie. A member's score does not depend on
// the other members, so removing a member moves only the flows it had won, and
// adding one moves only the flows it now wins (each about 1/N); the rest keep
// their node. Established TCP flows do not move even then (pick_tcp_member). A
// one-member pool is the pinned route of before: no hashing at all.
__always_inline struct destination_entry* pick_pool_member(struct port_route_value* v, const struct lb_config* config, const uint8_t* src_addr, bool src_is_v6, uint16_t src_port_be) {
  uint32_t n = v->num_members;
  if (n == 0) {
    return NULL;
  }
  if (n == 1) {
    return &v->members[0];
  }
  uint32_t flow = pool_flow_hash(config, src_addr, src_is_v6, src_port_be);
  uint32_t best = 0;
  uint32_t best_score = mix32(flow ^ v->members[0].hash_key);
  for (uint32_t i = 1; i < PORT_ROUTE_POOL_MAX; ++i) {
    if (i >= n) {
      break;
    }
    uint32_t score = mix32(flow ^ v->members[i].hash_key);
    if (score > best_score) {
      best = i;
      best_score = score;
    }
  }
  if (best >= PORT_ROUTE_POOL_MAX) { // for the verifier
    return NULL;
  }
  return &v->members[best];
}

// pool_flow_map remembers the member each established TCP flow of a port route
// goes to, so a flow stays there when the pool changes, as long as the member is
// in it (pick_tcp_member). It is a cache over pick_pool_member, never needed to
// forward: a flow it does not hold is hashed.
//
// The packets that fill it come from outside, so its size is fixed and the least
// recently used entries go first. A segment with SYN or RST adds no entry: a SYN
// flood cannot push the established flows out. A flood of other segments can
// (mostly one with several segments per flow: entries used once go first), and
// then those flows are hashed again, as without the table.
//
// One LRU list for all CPUs: a flow keeps its entry when its packets arrive on
// another CPU, and one busy CPU can use the whole table. Lookups take no lock.
//
// l4lbdrv pins it (BindBalancer), so it outlives the agent and is taken over by
// the next object. An object with another key, value or map size starts an empty
// one; a change of meaning that keeps the sizes needs another map name.
#define POOL_FLOW_MAP_SIZE 65536 /* go: */

struct pool_flow_key {
  struct port_route_key route;
  uint8_t src_addr[16]; // IPv4 as ::ffff:a.b.c.d
  uint16_t src_port;    // network byte order
  uint16_t pad;         // always 0 (part of the hash key)
} PACKED;

_Static_assert(sizeof(struct pool_flow_key) == 40, "pool_flow_key has no padding the verifier would call uninitialized");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, POOL_FLOW_MAP_SIZE);
  __type(key, struct pool_flow_key);
  __type(value, uint32_t); // the member's ip_address
} pool_flow_map SEC(".maps");

// init_pool_flow_key fills key (zeroed by the caller) for the flow from
// src_addr:src_port_be over route.
__always_inline void init_pool_flow_key(struct pool_flow_key* key, const struct port_route_key* route, const uint8_t* src_addr, bool src_is_v6, uint16_t src_port_be) {
  key->route = *route;
  if (src_is_v6) {
    __builtin_memcpy(key->src_addr, src_addr, 16);
  } else {
    key->src_addr[10] = 0xff;
    key->src_addr[11] = 0xff;
    __builtin_memcpy(&key->src_addr[12], src_addr, 4);
  }
  key->src_port = src_port_be;
}

// pool_member_at returns the pool's member with the address ip, or NULL when it
// is not in the pool.
__always_inline struct destination_entry* pool_member_at(struct port_route_value* v, uint32_t ip) {
  uint32_t n = v->num_members;
  for (uint32_t i = 0; i < PORT_ROUTE_POOL_MAX; ++i) {
    if (i >= n) {
      break;
    }
    if (v->members[i].ip_address == ip) {
      return &v->members[i];
    }
  }
  return NULL;
}

// pick_tcp_member chooses the member for a TCP segment. An established flow goes
// where pool_flow_map has it, while that member is in the pool. Everything else
// is hashed (pick_pool_member): a new connection, a flow the table does not hold,
// and one whose member left, which then stays at its new member.
//
// A SYN (without ACK) opens a connection, so it is always hashed and replaces the
// entry an earlier connection with the same source address and port left; else a
// client that reuses its ports would never reach a new member. The entry itself is
// added by the first segment after the SYN. If the pool changes between the two,
// that handshake can fail; the price for a table that SYNs cannot fill.
// The other price: nothing here can tell a forged SYN, so one with the address and
// port of an established flow puts that flow back on its hashed member. That moves
// it only if the pool changed since it opened, as every such flow moved without
// the table.
//
// One-member routes are remembered too: their flows must stay when a second
// member joins.
__always_inline struct destination_entry* pick_tcp_member(struct port_route_value* v, const struct port_route_key* route, const struct lb_config* config, const uint8_t* src_addr, bool src_is_v6, uint16_t src_port_be, uint8_t tcp_flags) {
  struct pool_flow_key key = {};
  init_pool_flow_key(&key, route, src_addr, src_is_v6, src_port_be);
  uint32_t* pinned = bpf_map_lookup_elem(&pool_flow_map, &key);
  if (pinned && (tcp_flags & (TH_SYN | TH_ACK)) != TH_SYN) {
    struct destination_entry* member = pool_member_at(v, *pinned);
    if (member) {
      return member;
    }
  }
  struct destination_entry* dest = pick_pool_member(v, config, src_addr, src_is_v6, src_port_be);
  if (!dest) {
    return NULL;
  }
  uint32_t ip = dest->ip_address;
  if (pinned) {
    // By key, not through the pointer: the table reuses an evicted entry at once,
    // for another flow.
    if (*pinned != ip) {
      bpf_map_update_elem(&pool_flow_map, &key, &ip, BPF_EXIST);
    }
  } else if ((tcp_flags & (TH_SYN | TH_RST)) == 0) {
    // On failure the flow stays hashed; its next segment tries again.
    bpf_map_update_elem(&pool_flow_map, &key, &ip, BPF_ANY);
  }
  return dest;
}

// lookup_port_route returns the destination a port route gives this packet
// ((vip16, proto, port_be) from the source src_addr:src_port_be), or NULL when
// no route forwards it (the caller falls back to its normal balancing). It sets
// *filtered (and counts the drop) when the port filter is enforced on the VIP
// and the (VIP, proto, port) has no entry, or when the port's source policy does not
// let src_addr in, routed or not: the caller drops the packet. The policy is asked for
// every packet, so it also ends the connections of a source it no longer admits. Its id
// is read before the route and after it: l4lbdrv writes a policy before the route it
// comes with and clears it after deleting the route, so a packet that finds the route
// has seen the policy in one of the two. tcp_flags
// is the TCP flags byte (0 for UDP, whose flows are always hashed).
__always_inline struct destination_entry* lookup_port_route(const uint8_t* vip16, uint16_t port_be, uint8_t proto, const struct lb_config* config, const uint8_t* src_addr, bool src_is_v6, uint16_t src_port_be, uint8_t tcp_flags, struct stat_counters* c, bool* filtered) {
  struct port_route_key key = {};
  __builtin_memcpy(key.vip, vip16, sizeof(key.vip));
  key.port = port_be;
  key.proto = proto;
  uint32_t policy = source_policy_of(proto, port_be);
  struct port_route_value* v = bpf_map_lookup_elem(&port_route_map, &key);
  uint32_t policy_now = source_policy_of(proto, port_be);
  if (!source_admitted(policy, src_addr, src_is_v6) ||
      (policy_now != policy && !source_admitted(policy_now, src_addr, src_is_v6))) {
    *filtered = true;
    count_source_policy_drop(proto);
    return NULL;
  }
  *filtered = false;
  if (!v) {
    if (port_filter_enforced(config, src_is_v6)) {
      *filtered = true;
      count_port_filter_drop(proto);
    }
    return NULL;
  }
  if (v->action != PORT_ROUTE_ACTION_FORWARD) {
    return NULL; // ALLOW (or an action this object does not know): balance as usual
  }
  struct destination_entry* dest = proto == IPPROTO_TCP
      ? pick_tcp_member(v, &key, config, src_addr, src_is_v6, src_port_be, tcp_flags)
      : pick_pool_member(v, config, src_addr, src_is_v6, src_port_be);
  if (!dest) {
    return NULL;
  }
  ++c->port_route_forward_total;
  return dest;
}

#if DEBUG_LB_MAIN
#define debugk(fmt, ...) bpf_printk(fmt, ##__VA_ARGS__)
#else
#define debugk(fmt, ...) \
  do {                   \
  } while (0)
#endif

struct quic_long_packet {
   uint8_t first_byte;
   uint8_t version[4];
   uint8_t dst_conn_id_len;
} PACKED;

struct quic_short_packet {
   uint8_t first_byte;
} PACKED;

#define QUICLB_CONNECTION_ID_SIZE 17
#define QUICLB_CONNECTION_ID_CONFIG_ROTATION(x) (((x) & 0xe0) >> 5)
#define QUICLB_CONNECTION_ID_RANDOM_VALUE(x) ((x) & 0x1f)
#define QUICLB_CONNECTION_ID_SERVER_ID(x) ((((uint32_t)(x[0]) << 24) | \
   ((uint32_t)(x[1]) << 16) | \
   ((uint32_t)(x[2]) << 8) | \
   ((uint32_t)(x[3]))))

// big-endian format
struct quiclb_connection_id {
  uint8_t first_byte; // 3 bit: config_rotation, 5 bit: random value
  uint8_t server_id[4]; // 4 byte server id, to ensure server id space enough large
  uint8_t nonce[12]; // 12 byte padding, can be used for future extensions
} PACKED; // 17 bytes total, for optimization

// LRUキャッシュの定義
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct quiclb_connection_id);
    __type(value, __u32);
} connid_cache SEC(".maps");


// 普通にメモリコピーのループを使うと最適化により
// error: lb.c:294:15: in function test_decrypt i32 (ptr): A call to built-in function 'memset' is not supported.
// のようなエラーになるためvolatileを使う
#define VOLATILE(x) ((volatile uint8_t*)(x))
#define HALF_LEN(x) (((x) + 1) / 2)
#define CHECK_VOLATILE(x,cmp,ret) if(*VOLATILE(&x) > cmp) { \
    debugk("ASSERTION FAILURE: %s > %d", #x, cmp); \
    return ret; \
}
#define DEFINE_HALF_LEN(ret) const uint8_t half_len = HALF_LEN(full_len);

__always_inline void expand(uint8_t out[16],uint8_t* input, uint8_t full_len,uint8_t pass) {
  DEFINE_HALF_LEN();
  /*
  for(int i = 0; i < half_len; i++) {
     VOLATILE(out)[i] = input[i];
  }
  */
  memcpy(out,input,half_len);
  /*
  for(int i = half_len; i < 16; i++) {
     VOLATILE(out)[i] = 0;
  }*/
  memset(&out[half_len],0,16 - half_len);
  out[14] = full_len; // length
  out[15] = pass;
}

__always_inline int split(uint8_t* left,uint8_t* right,const uint8_t* input,uint8_t full_len) {
    if(full_len < 5 || full_len > 19) {
      return -EINVAL;
    }
    DEFINE_HALF_LEN();
    const uint8_t right_start = full_len - half_len;
    for (uint8_t i = 0; i < half_len; i++) {
        VOLATILE(left)[i] = input[i];
    }
    for (uint8_t i = 0; i < half_len; i++) {
        VOLATILE(right)[i] = input[i + right_start];
    }
    if(full_len & 1) {
        left[half_len - 1] &= 0xf0;
        right[0] &= 0x0f;
    }
    return 0;
}

__always_inline void concat(uint8_t* output, const uint8_t* left, const uint8_t* right,uint8_t full_len) {
    DEFINE_HALF_LEN();
    const int right_start = full_len - half_len;
    for (int i = 0; i < half_len; i++) {
       VOLATILE(output)[i] = left[i];
    }
    for (int i = 0; i < half_len; i++) {
       VOLATILE(output)[i + right_start] = right[i];
    }
    if(full_len & 1) {
        output[half_len - 1] = (left[half_len - 1] & 0xf0) | (right[0] & 0x0f);
    }
}

__always_inline void xor_assign(uint8_t* out, uint8_t* in,uint8_t len) {
    for (int i = 0; i < len; i++) {
        out[i] ^= in[i];
    }
}

// from https://github.com/torvalds/linux/blob/master/kernel/bpf/crypto.c#L30
// GPL-2.0

// see https://github.com/torvalds/linux/blob/d91a46d6805af41e7f2286e0fc22d498f45a682b/tools/testing/selftests/bpf/progs/crypto_common.h#L30
__always_inline struct __crypto_ctx_value *crypto_ctx_value_lookup(void)
{
    uint32_t key = 0;

    return bpf_map_lookup_elem(&__crypto_ctx_map, &key);
}


__always_inline void print_half(const char* name, uint8_t* data) {
    uint64_t high;
    uint16_t low;
    high = (uint64_t)(data[0]) << 56 |
           (uint64_t)(data[1]) << 48 |
           (uint64_t)(data[2]) << 40 |
           (uint64_t)(data[3]) << 32 |
           (uint64_t)(data[4]) << 24 |
           (uint64_t)(data[5]) << 16 |
           (uint64_t)(data[6]) << 8 |
           (uint64_t)(data[7]);
    low = (data[8] << 8) | data[9];
    debugk("DEBUG: %s=%016lx%04x", name, high, low);
}

__always_inline void print_key(const char* name, const uint8_t* key) {
    uint64_t high, low;
    high = (uint64_t)(key[0]) << 56 |
           (uint64_t)(key[1]) << 48 |
           (uint64_t)(key[2]) << 40 |
           (uint64_t)(key[3]) << 32 |
           (uint64_t)(key[4]) << 24 |
           (uint64_t)(key[5]) << 16 |
           (uint64_t)(key[6]) << 8 |
           (uint64_t)(key[7]);
    low = ((uint64_t)(key[8]) << 56) |
          ((uint64_t)(key[9]) << 48) |
          ((uint64_t)(key[10]) << 40) |
          ((uint64_t)(key[11]) << 32) |
          ((uint64_t)(key[12]) << 24) |
          ((uint64_t)(key[13]) << 16) |
          ((uint64_t)(key[14]) << 8) |
          ((uint64_t)(key[15]));
    debugk("DEBUG: %s=%016lx%016lx", name, high, low);
}

__always_inline void print_full_connection_id(const char* name, const uint8_t* connection_id,uint8_t len) {
    uint64_t high, middle;
    uint32_t low;
#define ASSIGN(VAR,TYPE,SHIFT,INDEX) if(INDEX < len) { VAR |= ((TYPE)(connection_id[INDEX]) << SHIFT); }
    high = 0;
    ASSIGN(high, uint64_t, 56, 0);
    ASSIGN(high, uint64_t, 48, 1);
    ASSIGN(high, uint64_t, 40, 2);
    ASSIGN(high, uint64_t, 32, 3);
    ASSIGN(high, uint64_t, 24, 4);
    ASSIGN(high, uint64_t, 16, 5);
    ASSIGN(high, uint64_t, 8, 6);
    ASSIGN(high, uint64_t, 0, 7);
    middle = 0;
    ASSIGN(middle, uint64_t, 56, 8);
    ASSIGN(middle, uint64_t, 48, 9);
    ASSIGN(middle, uint64_t, 40, 10);
    ASSIGN(middle, uint64_t, 32, 11);
    ASSIGN(middle, uint64_t, 24, 12);
    ASSIGN(middle, uint64_t, 16, 13);
    ASSIGN(middle, uint64_t, 8, 14);
    ASSIGN(middle, uint64_t, 0, 15);
    low = 0;
    ASSIGN(low, uint32_t, 24, 16);
    ASSIGN(low, uint32_t, 16, 17);
    ASSIGN(low, uint32_t, 8, 18);
    ASSIGN(low, uint32_t, 0, 19);
    debugk("DEBUG: %s=%016lx%016lx%08x",name, high, middle, low);
}

struct tempbuffer_t {
    uint8_t buf[16];
};
struct temporary_encryption_buffer {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tempbuffer_t);
} temporary_encryption_buffer_map SEC(".maps");


// output length should be same as input length
__always_inline int connection_id_decrypt(uint8_t* output, const uint8_t* connection_id_bytes,uint8_t input_len,bool short_server_id, const char* context,struct stat_counters* c) {
    if(input_len == 0 || input_len > 20) {
        debugk("%s: input_len %d > 20, invalid for current implementation", context, input_len);
        return -EINVAL;
    }
    debugk("%s: input_len=%d, short_server_id=%u", context, input_len, short_server_id);
    uint8_t rotation = QUICLB_CONNECTION_ID_CONFIG_ROTATION(connection_id_bytes[0]);
    if(rotation == 7) {
        debugk("%s: rotation is 7, which is not supported", context);
        return -ENOTSUP;
    }
    struct __crypto_ctx_value *v = crypto_ctx_value_lookup();
    if (!v) {
        debugk("%s: no crypto context found", context);
        return -ENOENT;
    }
    struct bpf_crypto_ctx *ctx = (struct bpf_crypto_ctx*) v->ctx;
    if(!ctx) {
        debugk("%s: crypto context is NULL", context);
        return -ENOENT;
    }
    debugk("%s: crypto context found, ctx=%p", context, ctx);
    print_full_connection_id("encrypted_conn_id", connection_id_bytes, input_len);
    struct bpf_dynptr temporary_dynptr;
    struct tempbuffer_t* tempbuffer;
    const uint32_t zero = 0;
    tempbuffer = bpf_map_lookup_elem(&temporary_encryption_buffer_map, &zero);
    if(!tempbuffer) {
        debugk("%s:BUG!! no temporary encryption buffer found", context);
        return -ENOENT;
    }
    uint8_t* temporary = tempbuffer->buf;
    int ret = bpf_dynptr_from_mem(tempbuffer->buf,sizeof(tempbuffer->buf), 0, &temporary_dynptr);
    if (ret < 0) {
        debugk("%s: bpf_dynptr_from_mem failed with %d", context, ret);
        return ret;
    }
    int aes_result = 0;
  #define CHECK_AES_RESULT()    \
  if(aes_result < 0) { \
    debugk("%s: bpf_crypto_encrypt failed with %d", context, aes_result);  \
    return aes_result; \
  }
#define DO_AES_ECB()    \
 aes_result =  bpf_crypto_encrypt(ctx, &temporary_dynptr, &temporary_dynptr, NULL);\
  CHECK_AES_RESULT();\
 c->quiclb_encrypt_success_call_total++;

    const int full_len = input_len - 1;
    // see 4.4.1.  Special Case: Single Pass Encryption
    if(full_len == 16) { // special case for 16 byte connection ID see 
      debugk("%s: full_len is 16, using direct encryption", context);
      __builtin_memcpy(temporary, &connection_id_bytes[1], 16);
      aes_result = bpf_crypto_decrypt(ctx, &temporary_dynptr, &temporary_dynptr, NULL);
      CHECK_AES_RESULT();
      c->quiclb_decrypt_success_call_total++;
      output[0] = connection_id_bytes[0]; // first byte is not encrypted
      __builtin_memcpy(&output[1], temporary, 16);
      print_full_connection_id("decrypted_conn_id", output, input_len);
      return 0;
    }

    // see 4.4.2.  General Case: Four-Pass Encryption
    const int input_is_odd = full_len & 1;
    DEFINE_HALF_LEN();
    debugk("%s: full_len=%d, half_len=%d, input_is_odd=%d", context, full_len, half_len, input_is_odd);
    uint8_t left[10],right[10];
    int err =  split(left, right, &connection_id_bytes[1],full_len);
    if(err < 0) {
        debugk("%s: split failed with %d", context, err);
        return err;
    }
    print_half("left_2", left);
    print_half("right_2", right);
#define ROUND(n,input,output) \
    expand(temporary, input, full_len , n);\
    print_key("pass_" #n "_key", temporary); \
    DO_AES_ECB(); \
    xor_assign(output, temporary, half_len);\
    if(input_is_odd) { output[n%2 == 0? half_len - 1: 0] &= n%2 == 0? 0xf0 : 0x0f; }

    // right_2 -> left_1
    ROUND(4,right,left);
    print_half("left_1", left);
    // left_1 -> right_1
    ROUND(3,left,right);
    print_half("right_1", right);
    // right_1 -> left_0
    ROUND(2,right,left);
    print_half("left_0", left);
    // the internet draft says:
    // As the load balancer has no need for the nonce, it can conclude after
    // 3 passes as long as the server ID is entirely contained in left_0
    // (i.e., the nonce is at least as large as the server ID).  If the
    // server ID is longer, a fourth pass is necessary:
    if(!short_server_id) {
       // left_0 -> right_0
       ROUND(1,left,right);
       print_half("right_0", right);
    }

    output[0] = connection_id_bytes[0]; // first byte is not encrypted
    concat(&output[1], left, right, full_len);
    print_full_connection_id("decrypted_conn_id", output, input_len);
    return 0;
}

#define FNV_PRIME_32 16777619
#define FNV_OFFSET_32 2166136261


// とりあえず使える
__always_inline uint32_t fnv1a_hash(const void* data, size_t size) {
    const uint8_t* p = (const uint8_t*)data;
    uint32_t hash = FNV_OFFSET_32;

    for (size_t i = 0; i < size; ++i) {
        hash ^= p[i];
        hash *= FNV_PRIME_32;
    }

    return hash;
}


__always_inline uint32_t hash_server_id(struct lb_config* config,uint8_t* src_ip,uint16_t src_port, uint8_t connid_first) {
    uint8_t buffer[7 + 4];
    buffer[0] = (src_ip[0]);
    buffer[1] = (src_ip[1]);
    buffer[2] = (src_ip[2]);
    buffer[3] = (src_ip[3]);
    buffer[4] = (src_port >> 8) & 0xFF; // first byte of src_port
    buffer[5] = src_port & 0xFF;        // second byte of src_port
    buffer[6] = connid_first;           // first byte of connection id
    buffer[7] = (config->server_id_hash_key >> 24) & 0xFF; // first byte of server_id_hash_key
    buffer[8] = (config->server_id_hash_key >> 16) & 0xFF; // second byte of server_id_hash_key
    buffer[9] = (config->server_id_hash_key >> 8) & 0xFF;  // third byte of server_id_hash_key
    buffer[10] = config->server_id_hash_key & 0xFF;         // fourth byte of server_id_hash_key
    // hash the server id based on src_ip, src_port and first byte of connection id
    uint32_t hash = fnv1a_hash(buffer, sizeof(buffer));
    // debugk("DEBUG: hash_server_id: src_ip=%u, src_port=%u, connid_first=%u, hash=%u", src_ip, src_port, connid_first, hash);
    return hash;
}

// What hash_server_id takes in place of the first connection ID byte for a TCP
// flow, which has none.
#define TCP_HASH_CONNID 0x55

__always_inline struct destination_entry* search_consistent_hash_based_destination(struct lb_config* config,uint32_t server_id) {
  // destination map is sorted by server_id, so we can use binary search
  // maximum entries is 255, so least 8 times of binary search is enough
  const uint32_t len = config->num_dests;
  uint32_t low = 1; // 1-based index
  uint32_t high = len;
  uint32_t mid = 0;
  size_t counter = 0;
  struct destination_entry* dest = NULL;
  while (low <= high && counter++ < 8) {
    mid = (low + high) / 2;
    dest = bpf_map_lookup_elem(&destinations_map, &mid);
    if (!dest) {
      debugk("BUG: search_consistent_hash_based_destination: no destination entry for mid %u", mid);
      return NULL; // no destination entry found
    }
    if (dest->hash_key == server_id) {
      return dest;
    }
    if (dest->hash_key < server_id) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  if(!dest) {
    debugk("search_consistent_hash_based_destination: no destination entry found for server_id %u", server_id);
    return NULL; // no destination entry found
  }
  if(server_id < dest->hash_key) {
    return dest; // return the next higher destination entry
  }
  // mid is [1, len]
  // if 5 elements
  // (1 % 5) + 1 = 2
  // (2 % 5) + 1 = 3
  // (3 % 5) + 1 = 4
  // (4 % 5) + 1 = 5
  // (5 % 5) + 1 = 1
  // so this is a wrap around
  mid = (mid % len) +1; // wrap around to the first entry if needed
  dest = bpf_map_lookup_elem(&destinations_map, &mid);
  if (!dest) {
    debugk("search_consistent_hash_based_destination: no destination entry found for mid %u", mid);
    return NULL; // no destination entry found  
  }
  debugk("search_consistent_hash_based_destination: found destination entry for server_id %u at mid %u", server_id, mid);
  return dest; // return the next higher destination entry
}

__always_inline struct destination_entry* handle_initial(uint32_t server_id,
struct lb_config* config,
struct stat_counters* c,
                                               const char* context) {
    debugk("%s (initial) server_id=%u", context, server_id);
    struct destination_entry* dest = search_consistent_hash_based_destination(config, server_id);
    if (!dest) {
      debugk("ASSERTION FAILURE: no dest entry for %u", server_id);
      ++c->quiclb_no_dest_entry_total;
      return NULL;
    }
    ++c->quiclb_initial_routing_packet_total;
    return dest;
}

// https://github.com/torvalds/linux/blob/01a412d06bc5786eb4e44a6c8f0f4659bd4c9864/kernel/bpf/crypto.c#L146
__always_inline struct destination_entry* handle_connection_id(struct quiclb_connection_id* conn_id,
                                               struct lb_config* config,
                                               struct stat_counters* c,
                                               const char* context,
                                               uint8_t* src_ip,
                                               uint16_t src_port
                                              ) {
    uint32_t* cached_server_id;
    if(config->flags & LB_CONFIG_FLAG_CONNID_CACHE_ENABLED) {
      cached_server_id = bpf_map_lookup_elem(&connid_cache, conn_id);
    } else {
      cached_server_id = NULL;
    }
    uint32_t server_id;
    if(!cached_server_id) {
      uint8_t output[QUICLB_CONNECTION_ID_SIZE];
      const uint8_t* conn_id_bytes  = (const uint8_t*)conn_id;
      uint8_t rotation = QUICLB_CONNECTION_ID_CONFIG_ROTATION(conn_id_bytes[0]);
      if(rotation == 7) {
        debugk("%s: rotation is 7, handle with original routing info", context);
        return handle_initial(hash_server_id(config, src_ip, src_port, conn_id_bytes[5/*nonce pos*/]), config, c, context);
      }
      int err = connection_id_decrypt(output, conn_id_bytes, QUICLB_CONNECTION_ID_SIZE, false, context, c);
      if(err < 0) {
        ++c->quiclb_invalid_crypto_context_total;
        debugk("%s: connection_id_decrypt failed with %d", context, err);
        return NULL;
      }
      server_id = QUICLB_CONNECTION_ID_SERVER_ID(((struct quiclb_connection_id*)(output))->server_id);
      debugk("%s conn_id server_id=%u", context, server_id);
      // update cache
      int cache_err = bpf_map_update_elem(&connid_cache, conn_id, &server_id, BPF_ANY);
      if(cache_err < 0) {
        debugk("%s: bpf_map_update_elem failed with %d, but continue", context, cache_err);
      }
    } else {
      ++c->quiclb_connid_cache_hit_total;
      server_id = *cached_server_id;
    }

    struct destination_entry* entry = search_consistent_hash_based_destination(config, server_id);
    if(!entry) {
      ++c->quiclb_no_dest_entry_total;
      return NULL;
    }
    return entry;
}

struct test_decrypt { /* go: */
  uint8_t connection_id[20];
  uint8_t len;
  uint8_t is_short_server_id; // 1 if short server id, 0 if long server id
} PACKED;

// One BPF subprogram per connection ID length. connection_id_decrypt needs its
// length as a constant (its copies are __builtin_memcpy of fixed sizes), so the
// test cannot pass the length at run time. Inlining all twenty lengths into
// test_decrypt gave it one frame over the 512-byte BPF stack with newer clang
// (each copy keeps its own bpf_printk argument arrays); as subprograms each
// length has its own frame, and only one of them is on the stack at a time.
#define DEFINE_TEST_DECRYPT_LEN(n) \
  static __noinline int test_decrypt_len_##n(uint8_t* io, bool short_server_id, struct stat_counters* c) { \
    return connection_id_decrypt(io, io, n, short_server_id, "test", c); \
  }
DEFINE_TEST_DECRYPT_LEN(1)
DEFINE_TEST_DECRYPT_LEN(2)
DEFINE_TEST_DECRYPT_LEN(3)
DEFINE_TEST_DECRYPT_LEN(4)
DEFINE_TEST_DECRYPT_LEN(5)
DEFINE_TEST_DECRYPT_LEN(6)
DEFINE_TEST_DECRYPT_LEN(7)
DEFINE_TEST_DECRYPT_LEN(8)
DEFINE_TEST_DECRYPT_LEN(9)
DEFINE_TEST_DECRYPT_LEN(10)
DEFINE_TEST_DECRYPT_LEN(11)
DEFINE_TEST_DECRYPT_LEN(12)
DEFINE_TEST_DECRYPT_LEN(13)
DEFINE_TEST_DECRYPT_LEN(14)
DEFINE_TEST_DECRYPT_LEN(15)
DEFINE_TEST_DECRYPT_LEN(16)
DEFINE_TEST_DECRYPT_LEN(17)
DEFINE_TEST_DECRYPT_LEN(18)
DEFINE_TEST_DECRYPT_LEN(19)
DEFINE_TEST_DECRYPT_LEN(20)

SEC("xdp")
int test_decrypt(struct xdp_md* ctx) {
  void* data_raw = (void*)(uint64_t)ctx->data;
  void* data_end = (void*)(uint64_t)ctx->data_end;
  if (data_raw + sizeof(struct test_decrypt) >
      data_end) {
    return -EINVAL;
  }
  struct test_decrypt* data = (struct test_decrypt*)data_raw;
  // The counters come from stat_counters_map, as in lb_main: a struct
  // stat_counters on the stack would take most of the 512 bytes that this frame
  // and the subprogram's share.
  const uint32_t map_key_zero = 0;
  struct stat_counters* c = bpf_map_lookup_elem(&stat_counters_map, &map_key_zero);
  if (!c) {
    return -ENOENT;
  }
  uint8_t input_output[21];
  for(int i = 0; i < sizeof(data->connection_id); i++) {
    input_output[i] = data->connection_id[i];
  }
  bool short_server_id = data->is_short_server_id;
  int res;
#define DO_DECRYPT(n) case n: res = test_decrypt_len_##n(input_output, short_server_id, c); break;
  switch(data->len) {
    DO_DECRYPT(1)
    DO_DECRYPT(2)
    DO_DECRYPT(3)
    DO_DECRYPT(4)
    DO_DECRYPT(5)
    DO_DECRYPT(6)
    DO_DECRYPT(7)
    DO_DECRYPT(8)
    DO_DECRYPT(9)
    DO_DECRYPT(10)
    DO_DECRYPT(11)
    DO_DECRYPT(12)
    DO_DECRYPT(13)
    DO_DECRYPT(14)
    DO_DECRYPT(15)
    DO_DECRYPT(16)
    DO_DECRYPT(17)
    DO_DECRYPT(18)
    DO_DECRYPT(19)
    DO_DECRYPT(20)
    default:
      debugk("ASSERTION FAILURE: len %d is not in range [1,20]", data->len);
      return -EINVAL;
  }
#undef DO_DECRYPT
  // Re-derive the packet pointers, so the write-back does not depend on the
  // verifier keeping their range across the subprogram call (it drops them after
  // a callee that may change packet data; these do not, today).
  data_raw = (void*)(uint64_t)ctx->data;
  data_end = (void*)(uint64_t)ctx->data_end;
  if (data_raw + sizeof(struct test_decrypt) > data_end) {
    return -EINVAL;
  }
  data = (struct test_decrypt*)data_raw;
  for(int i = 0; i < sizeof(data->connection_id); i++) {
    data->connection_id[i] = input_output[i];
  }
  return res;
}

__always_inline void compute_ip_checksum(struct iphdr* ip) {
    // Reset checksum
    ip->check = 0;
    uint32_t  sum = 0;
    for(int i = 0; i < sizeof(struct iphdr) / 2; i++) {
        // Calculate checksum using 16-bit words
        __u16* word = (__u16*)((uint8_t*)ip + i * 2);
        sum += *word;
    }
    // Fold 32-bit sum to 16 bits
    sum = (sum >> 16) + (sum & 0xffff);
    ip->check = ~sum;
}


// Without a branch per byte, which the verifier would follow one by one.
__always_inline bool ipv6_addr_is_zero(const uint8_t* addr) {
    uint8_t any = 0;
    for (int i = 0; i < 16; i++) {
        any |= addr[i];
    }
    return any == 0;
}

// Whether an echo request or a packet that is too big can be answered to this source: not
// to an address that is no single host's (RFC 1122 3.2.1.3 and 3.2.2, RFC 4291 2.5.2 and
// 2.7, RFC 4443 2.4 (e.6)).
__always_inline bool answerable_v4(uint32_t saddr) {
    uint32_t a = ntohl(saddr);
    return (a >> 24) != 0 && (a >> 28) != 0xe && a != 0xffffffff;
}
__always_inline bool answerable_v6(const uint8_t* saddr) {
    return saddr[0] != 0xff && !ipv6_addr_is_zero(saddr);
}

// send_mtu_exceeded turns the packet into an ICMPv4 Fragmentation Needed to its source, for
// XDP_TX. It returns false when the packet is to be dropped instead.
__always_inline bool send_mtu_exceeded(struct xdp_md* md,const struct lb_config* config) {
    void* data = (void*)(uint64_t)md->data;
    void* data_end = (void*)(uint64_t)md->data_end;
    const int hdr_size = sizeof(struct ethhdr) + 
                         sizeof(struct iphdr) + 
                         sizeof(struct icmphdr) +    
                         sizeof(struct iphdr) +
                         8;
    if (data + hdr_size > data_end) {
        debugk("ASSERTION FAILURE: packet too short for MTU exceeded response");
        return false;
    }
    struct ethhdr* eth = data;
    if (!answerable_v4(((struct iphdr*)(eth + 1))->saddr)) {
        return false;
    }
    uint8_t tmp_mac[ETH_ALEN];
    memcpy(tmp_mac, eth->h_source, ETH_ALEN);
    memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    memcpy(eth->h_dest, tmp_mac, ETH_ALEN);
    struct iphdr* ip = (struct iphdr*)(eth + 1);
    uint8_t original_ip_header[sizeof(struct iphdr) + 8];
    memcpy(original_ip_header, ip, sizeof(struct iphdr) + 8);
    // Swap source and destination IP addresses
    __be32 temp = ip->saddr;
    ip->id = 0; // Set ID to 0 for MTU exceeded response
    ip->saddr = config->vip_address; // Use VIP as source address
    ip->daddr = temp; // Use original source address as destination address
    ip->protocol = IPPROTO_ICMP; // Change protocol to ICMP
    ip->tot_len = htons(sizeof(struct iphdr) + sizeof(struct icmphdr) + sizeof(struct iphdr) + 8);
    compute_ip_checksum(ip);
    struct icmphdr* icmp = (struct icmphdr*)(ip + 1);
    icmp->type = ICMP_DEST_UNREACH;
    icmp->code = ICMP_FRAG_NEEDED;
    icmp->un.frag.mtu = htons(config->mtu - sizeof(struct iphdr));
    debugk("DEBUG: Sending MTU exceeded response with mtu %d", config->mtu - sizeof(struct iphdr));
    icmp->checksum = 0; // checksum is not needed for XDP programs
    struct iphdr* original_ip = (struct iphdr*)(icmp + 1);
    // Copy the original IP header after the ICMP header
    memcpy(original_ip, original_ip_header, sizeof(struct iphdr) + 8);
    uint32_t sum = 0;
    const int hdr_size_icmp = sizeof(struct icmphdr) + sizeof(struct iphdr) + 8;
    for(int i = 0; i < hdr_size_icmp / 2; i++) {
        // Calculate checksum using 16-bit words
        __u16* word = (__u16*)(icmp) + i;
        sum += *word;
    }
    sum = (sum >> 16) + (sum & 0xffff);
    icmp->checksum =(uint16_t)~sum; // Final checksum
    int current_size = data_end - data;
    if (current_size > hdr_size) {
        bpf_xdp_adjust_tail(md,  hdr_size - current_size);
    }
    int new_size = md->data_end - md->data;
    debugk("DEBUG: MTU exceeded response size adjusted from %d to %d", current_size, new_size);
    return true;
}

#define IPV6_LEAST_MTU 1280 // RFC 8200 5
// How much of the packet a Packet Too Big quotes: as much as fits in the least
// MTU of IPv6 (RFC 4443 2.4 (c)).
#define TOO_BIG_QUOTE (IPV6_LEAST_MTU - sizeof(struct ipv6hdr) - sizeof(struct icmp6hdr))
#define TOO_BIG_FRAME (sizeof(struct ethhdr) + IPV6_LEAST_MTU)

// The Packet Too Big messages are limited by a token bucket per CPU, as RFC 4443 2.4 (f)
// asks for: TOO_BIG_BURST at once, one more every TOO_BIG_INTERVAL_NS. Much more than its
// example for a small device (10 and 10/s): all sources share the bucket, and one whose
// message is left out because of another's packets sends its own again in vain. So the
// limit bounds what this costs (about 100 Mbit/s a CPU) and no more. too_big_rate_map holds when, by bpf_ktime_get_ns(), the
// bucket is full again. No lock: XDP programs on one CPU do not interrupt each other.
#define TOO_BIG_INTERVAL_NS 100000ULL
#define TOO_BIG_BURST 1000
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, __u64);
} too_big_rate_map SEC(".maps");

__always_inline bool too_big_take_token(void) {
    uint32_t zero = 0;
    __u64* full_at = bpf_map_lookup_elem(&too_big_rate_map, &zero);
    if (!full_at) {
        return false;
    }
    __u64 now = bpf_ktime_get_ns();
    __u64 t = *full_at > now ? *full_at : now;
    if (t - now > (TOO_BIG_BURST - 1) * TOO_BIG_INTERVAL_NS) {
        return false;
    }
    *full_at = t + TOO_BIG_INTERVAL_NS;
    return true;
}

// send_packet_too_big is send_mtu_exceeded for an IPv6 packet: it turns the packet
// into an ICMPv6 Packet Too Big from the VIP to the packet's source, for XDP_TX. The
// quoted packet stays where it is; the new headers go in front of it. It returns
// false when the packet is to be dropped instead: an MTU that leaves less than 1280
// for the inner packet cannot carry IPv6, and no source would go below that; a source
// that is no single host; or too many messages (too_big_take_token).
__always_inline bool send_packet_too_big(struct xdp_md* md, const struct lb_config* config) {
    uint32_t mtu = config->mtu;
    if (mtu < IPV6_LEAST_MTU + sizeof(struct iphdr)) {
        return false;
    }
    void* data = (void*)(uint64_t)md->data;
    void* data_end = (void*)(uint64_t)md->data_end;
    if (data + sizeof(struct ethhdr) + TOO_BIG_QUOTE > data_end) {
        return false;
    }
    struct ipv6hdr* too_big = (struct ipv6hdr*)(data + sizeof(struct ethhdr));
    if (!answerable_v6(too_big->saddr.s6_addr) || !too_big_take_token()) {
        return false;
    }
    struct ethhdr old_eth;
    __builtin_memcpy(&old_eth, data, sizeof(old_eth));
    int excess = (int)(data_end - data) - (int)(sizeof(struct ethhdr) + TOO_BIG_QUOTE);
    if (bpf_xdp_adjust_tail(md, -excess) ||
        bpf_xdp_adjust_head(md, -(int)(sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr)))) {
        return false;
    }
    data = (void*)(uint64_t)md->data;
    data_end = (void*)(uint64_t)md->data_end;
    if (data + TOO_BIG_FRAME > data_end) {
        return false;
    }
    struct ethhdr* eth = data;
    __builtin_memcpy(eth->h_dest, old_eth.h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, old_eth.h_dest, ETH_ALEN);
    eth->h_proto = htons(ETH_P_IPV6);
    struct ipv6hdr* ip = (struct ipv6hdr*)(eth + 1);
    struct icmp6hdr* icmp = (struct icmp6hdr*)(ip + 1);
    struct ipv6hdr* quote = (struct ipv6hdr*)(icmp + 1);
    *(uint32_t*)ip = htonl(6U << 28); // version; no traffic class or flow label
    ip->payload_len = htons(IPV6_LEAST_MTU - sizeof(struct ipv6hdr));
    ip->nexthdr = IPPROTO_ICMPV6;
    ip->hop_limit = 64;
    __builtin_memcpy(&ip->saddr, config->vipv6_address, sizeof(ip->saddr));
    __builtin_memcpy(&ip->daddr, &quote->saddr, sizeof(ip->daddr));
    icmp->icmp6_type = ICMPV6_PKT_TOOBIG;
    icmp->icmp6_code = 0;
    icmp->icmp6_cksum = 0;
    icmp->icmp6_mtu = htonl(mtu - sizeof(struct iphdr));

    // The checksum covers the pseudo-header (RFC 8200 8.1) and the whole message;
    // bpf_csum_diff takes at most 512 bytes at a time.
    uint32_t pseudo[2] = {htonl(IPV6_LEAST_MTU - sizeof(struct ipv6hdr)), htonl(IPPROTO_ICMPV6)};
    _Static_assert(IPV6_LEAST_MTU - sizeof(struct ipv6hdr) == 512 + 512 + 216, "the message is summed in these parts");
    int64_t sum = bpf_csum_diff(NULL, 0, (__be32*)&ip->saddr, 32, 0);
    sum = bpf_csum_diff(NULL, 0, pseudo, sizeof(pseudo), sum);
    sum = bpf_csum_diff(NULL, 0, (__be32*)icmp, 512, sum);
    sum = bpf_csum_diff(NULL, 0, (__be32*)((void*)icmp + 512), 512, sum);
    sum = bpf_csum_diff(NULL, 0, (__be32*)((void*)icmp + 1024), 216, sum);
    uint32_t folded = (uint32_t)sum;
    folded = (folded >> 16) + (folded & 0xffff);
    folded = (folded >> 16) + (folded & 0xffff);
    icmp->icmp6_cksum = (uint16_t)~folded;
    return true;
}

// send_icmp_echo_reply turns a VIP-destined ICMPv4 echo request in place into an
// echo reply and leaves it for XDP_TX: swap the L2 addresses, swap the L3
// addresses (source becomes the VIP), flip the ICMP type 8->0. Same size in and
// out (payload untouched), so no length adjustment. The ICMP checksum is patched
// incrementally (RFC 1624) off the single 16-bit word that changed — the type/
// code word went from 0x0800 to 0x0000 — instead of re-summing the variable-
// length payload (which a bounded eBPF loop can't walk safely). Caller must have
// verified eth + iphdr + icmphdr are within bounds and protocol == ICMP.
__always_inline void send_icmp_echo_reply(struct xdp_md* md, const struct lb_config* config) {
    void* data = (void*)(uint64_t)md->data;
    void* data_end = (void*)(uint64_t)md->data_end;
    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct icmphdr) > data_end) {
        return;
    }
    struct ethhdr* eth = data;
    uint8_t tmp_mac[ETH_ALEN];
    memcpy(tmp_mac, eth->h_source, ETH_ALEN);
    memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    memcpy(eth->h_dest, tmp_mac, ETH_ALEN);

    struct iphdr* ip = (struct iphdr*)(eth + 1);
    __be32 client = ip->saddr;
    ip->saddr = config->vip_address; // reply from the VIP
    ip->daddr = client;
    ip->ttl = 64;
    compute_ip_checksum(ip);

    struct icmphdr* icmp = (struct icmphdr*)(ip + 1);
    // type/code is one 16-bit word: request is 0x08 0x00, reply is 0x00 0x00.
    // RFC 1624 incremental update: HC' = ~(~HC + ~m + m'), with m=htons(0x0800),
    // m'=htons(0x0000). ~m' is 0xffff, which is the additive identity, so it drops.
    uint32_t sum = (uint16_t)~icmp->checksum;
    sum += (uint16_t)~htons(0x0800);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    icmp->type = ICMP_ECHOREPLY;
    icmp->code = 0;
    icmp->checksum = (uint16_t)~sum;
}

// send_icmp6_echo_reply is send_icmp_echo_reply for an ICMPv6 echo request to the
// IPv6 VIP. The caller has verified that the ICMPv6 header is within bounds.
__always_inline void send_icmp6_echo_reply(struct ethhdr* eth, struct ipv6hdr* ip, struct icmp6hdr* icmp, const struct lb_config* config) {
    uint8_t mac[ETH_ALEN];
    __builtin_memcpy(mac, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, mac, ETH_ALEN);
    __builtin_memcpy(&ip->daddr, &ip->saddr, sizeof(ip->daddr));
    __builtin_memcpy(&ip->saddr, config->vipv6_address, sizeof(ip->saddr));
    ip->hop_limit = 64;
    // The checksum also covers the addresses, but swapping them does not change the
    // sum. The type goes from 128 to 129: the type/code word grows by 0x0100, and so
    // does the sum the checksum is the complement of (RFC 1624).
    icmp->icmp6_type = ICMPV6_ECHO_REPLY;
    uint32_t sum = (uint16_t)~icmp->icmp6_cksum + (uint32_t)htons(0x0100);
    sum = (sum & 0xffff) + (sum >> 16);
    icmp->icmp6_cksum = (uint16_t)~sum;
}

#define IP_KEY_FAMILY_IPV4 0 /* go: */
#define IP_KEY_FAMILY_IPV6 1 /* go: */

struct ip_key_t { /* go: */
    uint8_t family;          // 4 bytes 0: IPv4, 1: IPv6
    uint8_t protocol;        // protocol number (e.g., TCP=6, UDP=17)
    uint16_t dest_port;        // destination port in network byte order
    uint32_t pad;             // 4 bytes for future use
    uint8_t addr_prefix[8];  // address prefix (ipv4: first 24 bits, ipv6: first 64 bits)
} PACKED;

struct transport_header {
    uint16_t src_port;
    uint16_t dest_port;
} PACKED;


struct isn_lsb_distribution {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 256);
    __type(key, uint32_t);
    __type(value, __u64);
} isn_lsb_distribution_map SEC(".maps");

__always_inline void count_isn_lsb(uint32_t isn) {
    uint32_t lsb = isn & 0xFF;
    __u64* counter = bpf_map_lookup_elem(&isn_lsb_distribution_map, &lsb);
    if(counter) {
        __sync_fetch_and_add(counter, 1);
    }
}

struct src_ip_counters {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 1024); // * 12 cpu
    __type(key, struct ip_key_t);
    __type(value, __u64);
} src_ip_counters_map SEC(".maps");

// Pure SYNs (SYN without ACK) per source / protocol / destination port, same key
// as src_ip_counters_map: a source whose packets are all SYNs never completes a
// handshake — the scanner shape.
struct src_ip_syn_counters {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 1024); // * 12 cpu
    __type(key, struct ip_key_t);
    __type(value, __u64);
} src_ip_syn_counters_map SEC(".maps");

struct packet_size_map {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1519); // max packet size
  __type(key, uint32_t);
  __type(value, __u64);
} packet_size_map SEC(".maps");

__always_inline void bump_src_counter(void* map, void* key) {
    __u64* counter = bpf_map_lookup_elem(map, key);
    if(!counter) {
        // because map is per-cpu, we can safely create new entry
        __u64 initial_value = 1;
        int err = bpf_map_update_elem(map, key, &initial_value, BPF_NOEXIST);
        if(err < 0) {
            debugk("DEBUG: bump_src_counter: bpf_map_update_elem failed with %d", err);
        }
    } else {
        __sync_fetch_and_add(counter, 1);
    }
}

__always_inline void count_src_ip(uint8_t* src_ip, uint8_t ip_version,uint8_t protocol,uint16_t dest_port, bool pure_syn) {
    struct ip_key_t key = {};
    key.protocol = protocol;
    key.dest_port = dest_port;
    key.pad = 0;
    if(ip_version == 4) {
        key.family = IP_KEY_FAMILY_IPV4;
        key.addr_prefix[0] = src_ip[0];
        key.addr_prefix[1] = src_ip[1];
        key.addr_prefix[2] = src_ip[2];
        key.addr_prefix[3] = src_ip[3]; // currently, count full ipv4 address
        key.addr_prefix[4] = 0; // padding
        key.addr_prefix[5] = 0; // padding
        key.addr_prefix[6] = 0; // padding
        key.addr_prefix[7] = 0; // padding  
    } else if(ip_version == 6) {
        key.family = IP_KEY_FAMILY_IPV6;
        key.addr_prefix[0] = src_ip[0];
        key.addr_prefix[1] = src_ip[1];
        key.addr_prefix[2] = src_ip[2];
        key.addr_prefix[3] = src_ip[3];
        key.addr_prefix[4] = src_ip[4];
        key.addr_prefix[5] = src_ip[5];
        key.addr_prefix[6] = src_ip[6];
        key.addr_prefix[7] = src_ip[7];
    } else {
        return; // unsupported ip version
    }
    bump_src_counter(&src_ip_counters_map, &key);
    if(pure_syn) {
        bump_src_counter(&src_ip_syn_counters_map, &key);
    }
}

// count_path_probe_reply counts the packet if it is an answer to a path probe of this
// node, and reports whether it is. Its source is the VIP: count_src_ip would show it like
// a packet that forges the VIP as its source. The address and the ICMP type do not tell
// the two apart; the tag does, which only who saw a probe knows.
__always_inline bool count_path_probe_reply(const struct iphdr* ip, const void* data_end, uint32_t vip, uint32_t self) {
    if (vip == 0 || ip->saddr != vip || ip->daddr != self || ip->protocol != IPPROTO_ICMP ||
        ip->version != 4 || ip->ihl != 5 || (ip->frag_off & htons(IP_MF | IP_OFFMASK)) != 0) {
        return false;
    }
    const struct icmphdr* icmp = (const struct icmphdr*)(ip + 1);
    const struct path_probe_tag* got = (const struct path_probe_tag*)(icmp + 1);
    if ((const void*)(got + 1) > data_end || icmp->type != ICMP_ECHOREPLY || icmp->code != 0) {
        return false;
    }
    const uint32_t zero = 0;
    const struct path_probe_tag* tag = bpf_map_lookup_elem(&path_probe_tag_map, &zero);
    if (!tag || (tag->word[0] | tag->word[1]) == 0 || got->word[0] != tag->word[0] || got->word[1] != tag->word[1]) {
        return false;
    }
    __u64* n = bpf_map_lookup_elem(&path_probe_reply_map, &zero);
    if (n) {
        *n += 1; // per-CPU slot
    }
    return true;
}

// quic_long_counters_map counts, per source, the VIP-bound UDP datagrams whose
// payload starts like a QUIC long header (RFC 8999 section 5.1: the first
// byte's high bit set, a 32-bit version, the DCID length, the DCID, the SCID
// length), by what that header says. It is counted before the source block,
// the port filter and the port routes decide the datagram, so it also holds
// what this node drops or sends to another node: datagrams no backend's QUIC
// stack ever reads. Any UDP port counts: dest_port tells the QUIC port from
// payloads that only happen to start with a byte of 0x80 or more.
//
// The fields are the bytes as sent, uninterpreted: version in network order
// (0 = Version Negotiation, a greasing or unknown version included),
// first_bits = first byte & 0xf0 (0x80 header form, 0x40 the fixed bit of
// QUIC v1/v2, 0x30 the long packet type, whose meaning depends on the version;
// the low four bits are header-protected and left out), dcid_len / scid_len
// 0..255 as RFC 8999 allows (v1 and v2 allow at most 20). A datagram that ends
// before its SCID length byte counts with QUIC_LONG_FLAG_NO_SCID_LEN and
// scid_len 0; one shorter than first byte + version + DCID length is not
// counted.
//
// Not a go: struct: l4lbdrv asserts the layout of every go: struct in the
// object it loads, so a new one would make an object built before this map
// fail to load. l4lbdrv mirrors the key by hand (quicLongKey) and reads the
// map only when its key size is this one.
#define QUIC_LONG_COUNTERS_SIZE 1024
#define QUIC_LONG_FLAG_NO_SCID_LEN 0x01
#define QUIC_LONG_FIXED_LEN 6 // first byte, version, DCID length

struct quic_long_key {
    uint8_t family;         // IP_KEY_FAMILY_*
    uint8_t first_bits;     // first byte & 0xf0
    uint16_t dest_port;     // network byte order
    uint8_t version[4];     // as sent
    uint8_t dcid_len;
    uint8_t scid_len;
    uint8_t flags;          // QUIC_LONG_FLAG_*
    uint8_t pad;            // always 0 (part of the hash key)
    uint8_t addr_prefix[8]; // as ip_key_t: the IPv4 address, or the IPv6 /64
} PACKED;

_Static_assert(sizeof(struct quic_long_key) == 20, "quic_long_key is mirrored in l4lbdrv (quicLongKey)");
_Static_assert(__builtin_offsetof(struct quic_long_key, version) == 4, "quic_long_key is mirrored in l4lbdrv (quicLongKey)");
_Static_assert(__builtin_offsetof(struct quic_long_key, dcid_len) == 8, "quic_long_key is mirrored in l4lbdrv (quicLongKey)");
_Static_assert(__builtin_offsetof(struct quic_long_key, addr_prefix) == 12, "quic_long_key is mirrored in l4lbdrv (quicLongKey)");

struct quic_long_counters {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, QUIC_LONG_COUNTERS_SIZE);
    __type(key, struct quic_long_key);
    __type(value, __u64);
} quic_long_counters_map SEC(".maps");

// count_quic_long counts a UDP datagram (udp points at its header, src_ip at
// the IP source address) in quic_long_counters_map if its payload starts with
// a long header. The payload ends where the UDP length says, not at the end
// of the frame: Ethernet padding after a short datagram is not header bytes.
__always_inline void count_quic_long(const uint8_t* src_ip, bool src_is_v6, const struct udphdr* udp, const void* data_end) {
    const uint8_t* p = (const uint8_t*)(udp + 1);
    if ((const void*)(p + QUIC_LONG_FIXED_LEN) > data_end) {
        return;
    }
    uint32_t udp_len = ntohs(udp->len);
    if (udp_len < sizeof(struct udphdr) + QUIC_LONG_FIXED_LEN) {
        return;
    }
    uint32_t payload_len = udp_len - sizeof(struct udphdr);
    if ((p[0] & 0x80) == 0) {
        return;
    }
    struct quic_long_key key = {};
    key.family = src_is_v6 ? IP_KEY_FAMILY_IPV6 : IP_KEY_FAMILY_IPV4;
    key.first_bits = p[0] & 0xf0;
    key.dest_port = udp->dest;
    key.version[0] = p[1];
    key.version[1] = p[2];
    key.version[2] = p[3];
    key.version[3] = p[4];
    key.dcid_len = p[5];
    // The SCID length byte follows the DCID: at most 255 bytes further on, a
    // bound the verifier has from the load of one byte.
    uint32_t scid_len_off = QUIC_LONG_FIXED_LEN + (uint32_t)p[5];
    const uint8_t* scid_len = p + scid_len_off;
    // Keep the pointer in one register from here on: were the compiler to
    // compute p + scid_len_off again for the load, the verifier would not
    // carry the range the comparison below proves over to that copy.
    asm volatile("" : "+r"(scid_len));
    if (scid_len_off < payload_len && (const void*)(scid_len + 1) <= data_end) {
        key.scid_len = *scid_len;
    } else {
        key.flags |= QUIC_LONG_FLAG_NO_SCID_LEN;
    }
    __builtin_memcpy(key.addr_prefix, src_ip, src_is_v6 ? 8 : 4);
    bump_src_counter(&quic_long_counters_map, &key);
}

#define PKT_INITIAL 0
#define PKT_HANDSHAKE 1
#define PKT_0RTT 2
#define PKT_RETRY 3

#define QUIC_LONG_PACKET_TYPE(t) ((t & 0x30) >> 4)

#define QUIC_VERSION_NEGOTIATION 0x00000000
#define QUIC_VERSION_1 0x00000001
#define QUIC_VERSION_2 0x6b3343cf

__always_inline void detect_quic_packet_type(struct quic_long_packet* pkt,struct stat_counters* c) {
  int pkt_type = -1;
  uint32_t version = (uint32_t)(pkt->version[0] << 24 |
                               pkt->version[1] << 16 |
                               pkt->version[2] << 8  |
                               pkt->version[3]); 
  switch(version)  {
    case QUIC_VERSION_NEGOTIATION:
      c->quiclb_version_negotiation_total++;
      break;
    case QUIC_VERSION_1: // version 1
      c->quiclb_version_1_total++;
      switch (QUIC_LONG_PACKET_TYPE(pkt->first_byte)) {
        case 0x00:
          pkt_type = PKT_INITIAL;
          break;
        case 0x01:
          pkt_type = PKT_0RTT;
          break;
        case 0x02:
          pkt_type = PKT_HANDSHAKE;
          break;
        case 0x03:
          pkt_type = PKT_RETRY;
          break;
        default:
          debugk("DEBUG: [BUG] detect_quic_packet_type: unknown long packet type %u",pkt->first_byte);
          break;
      }
      break;
    case QUIC_VERSION_2:
      // see https://datatracker.ietf.org/doc/html/rfc9369#name-long-header-packet-types
      c->quiclb_version_2_total++;
      switch(QUIC_LONG_PACKET_TYPE(pkt->first_byte)) {
        case 0x00:
          pkt_type = PKT_RETRY;
          break;
        case 0x01:
          pkt_type = PKT_INITIAL;
          break;
        case 0x02:
          pkt_type = PKT_0RTT;
          break;
        case 0x03:
          pkt_type = PKT_HANDSHAKE;
          break;
        default:
          debugk("DEBUG: [BUG] detect_quic_packet_type: unknown long packet type %u",pkt->first_byte);
          break;
      }
      break;
    default:
      c->quiclb_other_version_total++;
      break;
  }
  if(pkt_type == PKT_INITIAL) {
    c->quiclb_initial_packet_total++;
  }
  else if(pkt_type == PKT_HANDSHAKE) {
    c->quiclb_handshake_packet_total++;
  }
  else if(pkt_type == PKT_0RTT) {
    c->quiclb_zero_rtt_packet_total++;
  }
  else if(pkt_type == PKT_RETRY) {
    c->quiclb_retry_packet_total++;
  }
}

// handle_transport picks the destination of a packet to the VIP that is not ICMP and
// returns XDP_TX, or drops it. It never returns XDP_PASS: the kernel has no VIP, so it
// could only route the packet back to the router; and a kernel that does have the VIP
// would get what the port filter has not checked.
__always_inline int handle_transport(struct xdp_md* ctx,uint16_t ether_type,struct destination_entry** dest,void* next_ptr,uint8_t* src_addr,const uint8_t* vip16,size_t sizeofLinkNetwork,uint8_t protocol, struct lb_config* config,struct stat_counters* c) {
  const void* data = (void*)(uint64_t)ctx->data;
  const void* data_end = (void*)(uint64_t)ctx->data_end;
  if (protocol == IPPROTO_TCP) {
      // Now, we've verified that the packet is a TCP packet destined to the VIP.
      // Record them in the stats as they are eligible for load balancing.
      ++c->rx_packet_total;
      ++c->tcp_packet_total;
      c->rx_total_size += data_end - data;

      if(data + sizeofLinkNetwork +
            sizeof(struct tcphdr) > data_end) {
        ++c->too_short_packet_total;
        EXIT(XDP_DROP);
      }

      struct tcphdr* tcp = (struct tcphdr*)(next_ptr);
#define FLAG_IS(FLAG) ((TCP_FLAGS(tcp) & FLAG) != 0)
      bool flag_found = false;
      if(FLAG_IS(TH_SYN)) {
        if(FLAG_IS(TH_ACK)) {
          ++c->tcp_synack_packet_total;
        }
        else{
          ++c->tcp_syn_packet_total;
          count_isn_lsb(ntohl(tcp->seq));
        }
        flag_found = true;
      }
      if(FLAG_IS(TH_RST)) {
        ++c->tcp_rst_packet_total;
        flag_found = true;
      }
      if(FLAG_IS(TH_FIN)) {
        ++c->tcp_fin_packet_total;
        flag_found = true;
      }
      if(FLAG_IS(TH_URG)) {
        ++c->tcp_urg_packet_total;
        flag_found = true;
      }
      if(FLAG_IS(TH_PUSH)) {
        ++c->tcp_psh_packet_total;
        flag_found = true;
      }
      if(FLAG_IS(TH_ACK) && !FLAG_IS(TH_SYN)) { // SYN-ACKはsyn側でカウントしているため除外
        ++c->tcp_ack_packet_total;
        flag_found = true;
      }
      if(FLAG_IS(0x0040)) { /* ECE */
        ++c->tcp_ece_packet_total;
        flag_found = true;
      }
      if(FLAG_IS(0x0080)) { /* CWR */
        ++c->tcp_cwr_packet_total;
        flag_found = true;
      }
      if(!flag_found) {
        if(TCP_X2(tcp)) { /* other flags */
          ++c->tcp_other_flag_packet_total;
        } else {
          ++c->tcp_no_flag_packet_total;
        }
      }

      if(ether_type == htons(ETH_P_IP)) {
        debugk("incoming packet: ip=%pI4 port=%u", src_addr, ntohs(tcp->source));
      }
      else if(ether_type == htons(ETH_P_IPV6)) {
        debugk("incoming packet: ipv6=%pI6 port=%u", src_addr, ntohs(tcp->source));
      } else {
        debugk("ASSERTION FAILURE: ether_type %x is not supported", ether_type);
        ++c->non_supported_proto_packet_total;
        EXIT(XDP_DROP);
      }

      // A port route sends this (VIP, tcp, port) to its node (or a node of its
      // pool, per flow); otherwise spread by the consistent hash over the
      // popcache backends. With the port filter on, an undeclared port is
      // dropped here, and so is a source the port's policy does not admit.
      bool filtered = false;
      *dest = lookup_port_route(vip16, tcp->dest, IPPROTO_TCP, config, src_addr, ether_type == htons(ETH_P_IPV6), tcp->source, TCP_FLAGS(tcp), c, &filtered);
      if (filtered) {
        EXIT(XDP_DROP);
      }
      if (!*dest) {
        *dest = search_consistent_hash_based_destination(config, hash_server_id(config, src_addr, ntohs(tcp->source), TCP_HASH_CONNID));
      }
      if (!*dest) {
        ++c->tcp_no_dest_entry_total;
        EXIT(XDP_DROP);
      }
  }
  else if(protocol == IPPROTO_UDP) {
      // Now, we've verified that the packet is a UDP packet destined to the VIP.
      // Record them in the stats as they are eligible for load balancing.
      ++c->rx_packet_total;
      ++c->udp_packet_total;
      c->rx_total_size += data_end - data;

      if(data + sizeofLinkNetwork + sizeof(struct udphdr) > data_end) {
        ++c->too_short_packet_total;
        EXIT(XDP_DROP);
      }
      struct udphdr* udp = (struct udphdr*)(next_ptr);

      // A port route sends this (VIP, udp, port) to its node (or a node of its
      // pool, per 5-tuple) and skips QUIC-LB entirely: the payload need not be
      // QUIC (it may even be empty).
      // With the port filter on, an undeclared port is dropped here, and so is a
      // source the port's policy does not admit.
      bool filtered = false;
      *dest = lookup_port_route(vip16, udp->dest, IPPROTO_UDP, config, src_addr, ether_type == htons(ETH_P_IPV6), udp->source, 0, c, &filtered);
      if (filtered) {
        EXIT(XDP_DROP);
      }
      if (*dest) {
        return XDP_TX;
      }

      if(data + sizeofLinkNetwork +
            sizeof(struct udphdr) + 1 /*for QUIC first byte*/ > data_end) {
        ++c->too_short_packet_total;
        EXIT(XDP_DROP);
      }

      // QUIC fixed bitとして0x40というのがあるがあれはgrease拡張等で自由に反転できてしまうため
      // 判定として信用しちゃだめだと思われる see https://datatracker.ietf.org/doc/html/rfc9287
      if(config->quic_dest_port != 0) {
        if(udp->dest != config->quic_dest_port) {
          ++c->quiclb_no_dest_port_match_total;
          EXIT(XDP_DROP);
        }
      }
      const char* quic_first_byte = (const char*)(udp + 1);
      const int is_long_header = (quic_first_byte[0] & 0x80) == 0x80 ? 1 : 0;
      if(is_long_header) {
        ++c->quiclb_long_packet_total;
        // Long header
        /*RFC 9000 says least 8 byte for initial dst connection id so this least 1 byte requirements for destionation connection id is always satisfied*/
        if(data + sizeofLinkNetwork +
              sizeof(struct udphdr) + sizeof(struct quic_long_packet) + 1 > data_end) {
          ++c->quiclb_too_short_long_packet_total;
          EXIT(XDP_DROP);
        }

        struct quic_long_packet* quic = (struct quic_long_packet*)(udp + 1);
        detect_quic_packet_type(quic, c);
        if(quic->dst_conn_id_len != QUICLB_CONNECTION_ID_SIZE) {
          if(quic->dst_conn_id_len == 0) {
            // This is a connection ID rotation packet, which we do not support.
            ++c->quiclb_no_connection_id_total;
            EXIT(XDP_DROP);
          }
          uint32_t server_id = hash_server_id(config, src_addr, ntohs(udp->source), ((const uint8_t*)(quic+1))[0]) + 1;
          *dest = handle_initial(server_id, config, c, "long");
          if (!*dest) {
            EXIT(XDP_DROP);
          }
        }
        else {
          if(data + sizeofLinkNetwork +
              sizeof(struct udphdr) + sizeof(struct quic_long_packet) + sizeof(struct quiclb_connection_id) > data_end) {
            ++c->quiclb_too_short_long_packet_total;
            EXIT(XDP_DROP);
          }
          struct quiclb_connection_id* conn_id =
              (struct quiclb_connection_id*)(quic + 1);
    
          *dest = handle_connection_id(conn_id, config,c, "long", src_addr, ntohs(udp->source));
          if (!*dest) {
            EXIT(XDP_DROP);
          }
        }
      } else {
        ++c->quiclb_short_packet_total;
        // Short header
        if(data + sizeofLinkNetwork +
              sizeof(struct udphdr) + sizeof(struct quic_short_packet) + sizeof(struct quiclb_connection_id) > data_end) {
          ++c->too_short_packet_total;
          EXIT(XDP_DROP);
        }

        struct quic_short_packet* quic = (struct quic_short_packet*)(udp + 1);
        struct quiclb_connection_id* conn_id =
            (struct quiclb_connection_id*)(quic + 1);

        *dest = handle_connection_id(conn_id,config,c,"short", src_addr, ntohs(udp->source));

        if (!*dest) {
          EXIT(XDP_DROP);
        }
      }
      if(ether_type == htons(ETH_P_IP)) {
        debugk("handled QUIC packet: ip=%pI4 port=%u form=%s", src_addr, ntohs(udp->source),
              is_long_header ? "long" : "short");
      }
      else if(ether_type == htons(ETH_P_IPV6)) {
        debugk("handled QUIC packet: ip=%pI6 port=%u form=%s", src_addr, ntohs(udp->source),
              is_long_header ? "long" : "short");
      }
  } else {
    // Another protocol. For IPv6 also an extension header (a fragment has one),
    // whatever is behind it: the headers are not walked to TCP or UDP, a later
    // fragment has no ports, and netdp takes none of these packets for a pod.
    ++c->non_supported_proto_packet_total;
    EXIT(XDP_DROP);
  }
  return XDP_TX;
}

__always_inline bool ipv6_addr_equal(const uint8_t* addr1, const uint8_t* addr2) {
    for (int i = 0; i < 16; i++) {
        if (addr1[i] != addr2[i]) {
            return false;
        }
    }
    return true;
}
__always_inline uint16_t get_dest_port(void* data,void* data_end, uint8_t protocol) {
   if ((void*)data + sizeof(struct transport_header) > data_end){
        return 0; // not enough data
   }
   if(protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) { 
        struct transport_header* transport = (struct transport_header*)data;
        return transport->dest_port;
   }
   return 0;
}

// is_pure_syn: a TCP segment with SYN set and ACK clear (a connection opening).
__always_inline bool is_pure_syn(void* data, void* data_end, uint8_t protocol) {
   if(protocol != IPPROTO_TCP || (void*)data + sizeof(struct tcphdr) > data_end) {
        return false;
   }
   struct tcphdr* tcp = (struct tcphdr*)data;
   return (TCP_FLAGS(tcp) & TH_SYN) != 0 && (TCP_FLAGS(tcp) & TH_ACK) == 0;
}

// quoted_tcp_dest returns the destination of the TCP connection from
// client:client_port_be to route (a VIP and a TCP port of it), which an ICMP error
// quotes, or NULL when the port filter does not let the port in or its source policy
// the client. frag_needed_dest says how it is found.
__always_inline struct destination_entry* quoted_tcp_dest(struct lb_config* config, const struct port_route_key* route, uint8_t* client, bool is_v6, uint16_t client_port_be) {
  struct port_route_value* v = bpf_map_lookup_elem(&port_route_map, route);
  if (!v && port_filter_enforced(config, is_v6)) {
    return NULL;
  }
  if (!source_admitted(source_policy_of(IPPROTO_TCP, route->port), client, is_v6)) {
    return NULL;
  }
  if (v && v->action == PORT_ROUTE_ACTION_FORWARD) {
    struct pool_flow_key flow = {};
    init_pool_flow_key(&flow, route, client, is_v6, client_port_be);
    uint32_t* pinned = bpf_map_lookup_elem(&pool_flow_map, &flow);
    struct destination_entry* dest = pinned ? pool_member_at(v, *pinned) : NULL;
    if (!dest) {
      dest = pick_pool_member(v, config, client, is_v6, client_port_be);
    }
    if (dest) {
      return dest;
    }
  }
  return search_consistent_hash_based_destination(config, hash_server_id(config, client, ntohs(client_port_be), TCP_HASH_CONNID));
}

// The smallest MTU an IPv4 link may have (RFC 791).
#define IPV4_MIN_MTU 68

// frag_needed_dest returns the destination of the TCP connection that an ICMPv4
// Fragmentation Needed to the VIP is about, or NULL when the error is to be
// dropped. ip is the error's own header (IPv4 without options, to the VIP), in
// bounds together with the ICMP header behind it.
//
// Replies go from the destination straight to the client (DSR) with the VIP as
// their source, so a router on the way that cannot pass one tells the VIP, and
// the error arrives here; the connection, whose path MTU must shrink, is on the
// destination. The error quotes the reply's IP header and first 8 bytes (RFC
// 792): from VIP:port to client:port. The destination is the one a segment from
// that client gets on this front (handle_transport): the port route's member that
// pool_flow_map holds for the flow, else the hashed member, else the consistent
// hash. With several fronts the error may arrive at one that does not carry the
// flow (its outer source is the router); that front has no entry for it, and after
// a pool change its hash can name another member, whose kernel ignores the error.
// The connection then waits for TCP MTU probing (docs/path-mtu.md).
//
// The table is not written: anybody can send such an error, and one must not
// place, move or replace a flow (the lookup does mark an entry as recently used).
//
// Dropped:
//   - a fragment (the other ones have no ICMP header and quote to go by);
//   - a quote cut short, not of a TCP segment from the VIP, with IP options (the
//     destinations send none) or of a non-first fragment (it has no ports);
//   - a next-hop MTU no IPv4 link can have. 0 passes: a router older than RFC 1191
//     leaves the field zero. The lower bound for what is believed is the
//     kernel's that has the socket (net.ipv4.route.min_pmtu), and so is the check
//     that the quoted sequence number is in flight (RFC 5927);
//   - an error about a port the port filter does not let in, or about a client the
//     port's source policy does not (its connection has been cut). The policy is not
//     asked about the error's own source: that is a router;
//   - an error that would not fit the MTU once encapsulated: an ICMP error is not
//     answered with another (RFC 1122 3.2.2).
// UDP is dropped too: a QUIC connection is found by its connection ID, which the
// quote need not hold; popcache's QUIC would ignore the error (docs/path-mtu.md); and a forged
// one, which nothing in UDP tells, would lower the MTU of the client's TCP as well.
__always_inline struct destination_entry* frag_needed_dest(const struct iphdr* ip, const void* data_end, struct lb_config* config) {
  const struct icmphdr* icmp = (const struct icmphdr*)(ip + 1);
  const struct iphdr* quote = (const struct iphdr*)(icmp + 1);
  const struct transport_header* ports = (const struct transport_header*)(quote + 1);
  const uint16_t least = 2 * sizeof(struct iphdr) + sizeof(struct icmphdr) + 8;
  if ((const void*)ip + least > data_end || ntohs(ip->tot_len) < least) {
    return NULL;
  }
  if ((ip->frag_off & htons(IP_MF | IP_OFFMASK)) != 0 ||
      (data_end - (const void*)ip) + sizeof(struct iphdr) > config->mtu) {
    return NULL;
  }
  uint16_t mtu = ntohs(icmp->un.frag.mtu);
  if (mtu != 0 && mtu < IPV4_MIN_MTU) {
    return NULL;
  }
  if (quote->version != 4 || quote->ihl != 5 || quote->protocol != IPPROTO_TCP ||
      (quote->frag_off & htons(IP_OFFMASK)) != 0 || quote->saddr != config->vip_address) {
    return NULL;
  }
  struct port_route_key route = {};
  route.vip[10] = 0xff;
  route.vip[11] = 0xff;
  __builtin_memcpy(&route.vip[12], &quote->saddr, 4);
  route.port = ports->src_port;
  route.proto = IPPROTO_TCP;
  return quoted_tcp_dest(config, &route, (uint8_t*)&quote->daddr, false, ports->dest_port);
}

// packet_too_big_dest is frag_needed_dest for an ICMPv6 Packet Too Big (RFC 4443
// 3.2) to the IPv6 VIP; ip is the error's own header, right before the ICMPv6 header,
// and in bounds together with it. It matters more than its IPv4 counterpart: no IPv6
// router fragments, so without the error the connection stalls until TCP MTU probing
// starts. What differs:
//   - the least next-hop MTU is 1280, below which a node ignores the error (RFC 8201
//     4), and 0 has no meaning of its own;
//   - "a TCP segment from the VIP" is one right behind the fixed IPv6 header. The
//     destinations send no extension headers;
//   - a fragmented error does not get here: its next header is the fragment header.
// The code is not looked at: receivers ignore it (RFC 4443 3.2).
__always_inline struct destination_entry* packet_too_big_dest(const struct ipv6hdr* ip, const void* data_end, struct lb_config* config) {
  const struct icmp6hdr* icmp = (const struct icmp6hdr*)(ip + 1);
  const struct ipv6hdr* quote = (const struct ipv6hdr*)(icmp + 1);
  const struct transport_header* ports = (const struct transport_header*)(quote + 1);
  const uint16_t least = 2 * sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr) + 8;
  if ((const void*)ip + least > data_end || ntohs(ip->payload_len) < least - sizeof(struct ipv6hdr)) {
    return NULL;
  }
  if ((data_end - (const void*)ip) + sizeof(struct iphdr) > config->mtu ||
      ntohl(icmp->icmp6_mtu) < IPV6_LEAST_MTU) {
    return NULL;
  }
  if ((IPV6_VFC(quote) & IPV6_VERSION_MASK) != IPV6_VERSION || quote->nexthdr != IPPROTO_TCP ||
      !ipv6_addr_equal(quote->saddr.s6_addr, config->vipv6_address)) {
    return NULL;
  }
  struct port_route_key route = {};
  __builtin_memcpy(route.vip, config->vipv6_address, sizeof(route.vip));
  route.port = ports->src_port;
  route.proto = IPPROTO_TCP;
  return quoted_tcp_dest(config, &route, (uint8_t*)&quote->daddr, true, ports->dest_port);
}

// BFD (RFC 5880, asynchronous mode; RFC 5881, single hop, IPv4) with the router the
// node's BGP session goes to. The router finds out that this node is gone within the
// detection time instead of BGP's hold time, and takes the node's VIP routes out.
//
// The program that forwards the VIPs is the one that answers, so the session is up
// exactly while the node can forward, whether or not the agent runs: the answers carry
// the C bit (control plane independent), and an agent restart, over which BGP graceful
// restart keeps the routes, does not touch the session. l4lbdrv pins both maps
// (BindBalancer), so the next program goes on with the session of the one it replaces.
//
// XDP cannot send on its own, only answer. So one packet goes out per packet that comes
// in, and the router's rate is the rate of both directions:
//   - the Desired Min TX Interval sent is never below the router's own, or the router
//     would expect packets more often than its own packets fetch them;
//   - the detection timer is checked when the next packet arrives (nothing would be
//     sent in between either way) and by the agent, which reads bfd_state_map.
// The node takes the passive role: the router has to start.
//
// Not go: structs, for the reason given at quic_long_key; l4lbdrv mirrors them by hand
// (bfdConfig, bfdState).
#define BFD_PORT 3784
#define BFD_CONTROL_LEN 24
#define BFD_VERSION 1
#define BFD_SLOWEST_START_US 1000000 // RFC 5880 6.8.3: at least this while not Up

#define BFD_ADMIN_DOWN 0
#define BFD_DOWN 1
#define BFD_INIT 2
#define BFD_UP 3

#define BFD_DIAG_NONE 0
#define BFD_DIAG_EXPIRED 1
#define BFD_DIAG_NEIGHBOR_DOWN 3
#define BFD_DIAG_ADMIN_DOWN 7

// The second byte of the packet: the state (2 bits), then these.
#define BFD_FLAG_POLL 0x20
#define BFD_FLAG_FINAL 0x10
#define BFD_FLAG_CPI 0x08
#define BFD_FLAG_AUTH 0x04
#define BFD_FLAG_DEMAND 0x02
#define BFD_FLAG_MULTIPOINT 0x01

// The BFD Control packet (RFC 5880 4.1); bgp/bfd/wire/bfd.bgn is the same for Go.
struct bfd_control {
  uint8_t vers_diag;
  uint8_t state_flags;
  uint8_t detect_mult;
  uint8_t length;
  uint32_t my_discr;
  uint32_t your_discr;
  uint32_t desired_min_tx_us;
  uint32_t required_min_rx_us;
  uint32_t required_min_echo_rx_us;
} PACKED;
_Static_assert(sizeof(struct bfd_control) == BFD_CONTROL_LEN, "RFC 5880 4.1");

#define BFD_MODE_OFF 0        // BFD packets go to the kernel, as without BFD
#define BFD_MODE_ON 1
#define BFD_MODE_ADMIN_DOWN 2 // answer AdminDown: BFD was turned off here, the path has not failed

struct bfd_config {
  uint32_t peer_ip;     // network order
  uint32_t local_ip;    // network order
  uint32_t my_discr;    // network order, not 0; another one is another session
  uint32_t interval_us; // least TX and RX interval
  uint16_t src_port;    // network order
  uint8_t detect_mult;
  uint8_t mode;         // BFD_MODE_*
};

// Written by the program only. The packets of a session have one 5-tuple, so one CPU
// handles them and no lock is taken.
struct bfd_state {
  uint64_t last_rx_ns;    // bpf_ktime_get_ns() of the last packet that was not discarded
  uint64_t last_tx_ns;
  uint64_t detect_ns;     // the detection time that runs from last_rx_ns
  uint32_t state;         // BFD_*
  uint32_t diag;          // why it last left Up
  uint32_t remote_state;
  uint32_t my_discr;      // the session this is the state of (bfd_config.my_discr)
  uint32_t sent_tx_us;    // the intervals last sent
  uint32_t sent_rx_us;
  uint32_t detect_rx_us;  // the RX interval the router is known to go by
  uint32_t poll;          // 1: a Poll Sequence is under way
  uint32_t downs;         // times it went from Up to Down, the router's AdminDown not counted
  uint32_t discarded;     // packets of the router that RFC 5880 6.8.6 / RFC 5881 5 discard
};
_Static_assert(sizeof(struct bfd_config) == 20, "mirrored in l4lbdrv (bfdConfig)");
_Static_assert(sizeof(struct bfd_state) == 64, "mirrored in l4lbdrv (bfdState)");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, struct bfd_config);
} bfd_config_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, uint32_t);
  __type(value, struct bfd_state);
} bfd_state_map SEC(".maps");

__always_inline uint32_t bfd_max(uint32_t a, uint32_t b) { return a > b ? a : b; }

// bfd_next_state is the state after a packet with the state remote (RFC 5880 6.8.6).
__always_inline void bfd_next_state(struct bfd_state* st, uint32_t remote) {
  if (st->state == BFD_DOWN) {
    if (remote == BFD_DOWN) {
      st->state = BFD_INIT;
    } else if (remote == BFD_INIT) {
      st->state = BFD_UP;
    }
  } else if (remote == BFD_ADMIN_DOWN) {
    st->state = BFD_DOWN;
    st->diag = BFD_DIAG_NEIGHBOR_DOWN;
  } else if (st->state == BFD_INIT) {
    if (remote == BFD_INIT || remote == BFD_UP) {
      st->state = BFD_UP;
    }
  } else if (remote == BFD_DOWN) {
    st->state = BFD_DOWN;
    st->diag = BFD_DIAG_NEIGHBOR_DOWN;
    ++st->downs;
  }
}

// bfd_answer handles an IPv4 packet (no options, not to the VIP) if it is BFD from the
// router to this node: it turns the packet into the answer and returns XDP_TX, or
// returns XDP_DROP when there is none to send. -1: not such a packet.
__always_inline int bfd_answer(struct ethhdr* eth, struct iphdr* ip, const void* data_end) {
  const uint32_t zero = 0;
  struct udphdr* udp = (struct udphdr*)(ip + 1);
  struct bfd_control* pkt = (struct bfd_control*)(udp + 1);
  if (ip->protocol != IPPROTO_UDP || (ip->frag_off & htons(IP_MF | IP_OFFMASK)) != 0 ||
      (const void*)(udp + 1) > data_end || udp->dest != htons(BFD_PORT)) {
    return -1;
  }
  const struct bfd_config* cfg = bpf_map_lookup_elem(&bfd_config_map, &zero);
  struct bfd_state* st = bpf_map_lookup_elem(&bfd_state_map, &zero);
  if (!cfg || !st || cfg->mode == BFD_MODE_OFF || ip->saddr != cfg->peer_ip || ip->daddr != cfg->local_ip) {
    return -1;
  }

  // RFC 5881 5 (the sender is on this link: a router on the way would have lowered the
  // TTL), then RFC 5880 6.8.6 in its order. There is no authentication. The UDP
  // checksum is not checked: from a veth or a virtio NIC it is not filled in yet.
  if ((const void*)(pkt + 1) > data_end || ip->ttl != 255) {
    ++st->discarded;
    return XDP_DROP;
  }
  uint32_t udp_len = ntohs(udp->len);
  uint8_t flags = pkt->state_flags;
  uint32_t remote = flags >> 6;
  if (udp_len < sizeof(struct udphdr) + BFD_CONTROL_LEN || ntohs(ip->tot_len) < sizeof(struct iphdr) + udp_len ||
      (pkt->vers_diag >> 5) != BFD_VERSION || pkt->length < BFD_CONTROL_LEN ||
      pkt->length > udp_len - sizeof(struct udphdr) || pkt->detect_mult == 0 ||
      (flags & (BFD_FLAG_MULTIPOINT | BFD_FLAG_AUTH)) != 0 || pkt->my_discr == 0 ||
      (pkt->your_discr != 0 && pkt->your_discr != cfg->my_discr) ||
      (pkt->your_discr == 0 && remote != BFD_DOWN && remote != BFD_ADMIN_DOWN)) {
    ++st->discarded;
    return XDP_DROP;
  }

  uint64_t now = bpf_ktime_get_ns();
  if (st->my_discr != cfg->my_discr) { // a new session
    __builtin_memset(st, 0, sizeof(*st));
    st->state = BFD_DOWN;
    st->my_discr = cfg->my_discr;
  }
  uint32_t before = st->state;
  bool expired = (before == BFD_INIT || before == BFD_UP) && now - st->last_rx_ns > st->detect_ns;
  if (flags & BFD_FLAG_FINAL) {
    st->poll = 0;
    st->detect_rx_us = st->sent_rx_us;
  }
  // The agent takes "Up, and last_rx_ns long ago" for a failure, so last_rx_ns goes
  // first, before the state can become Up.
  uint32_t remote_tx_us = ntohl(pkt->desired_min_tx_us);
  uint32_t remote_rx_us = ntohl(pkt->required_min_rx_us);
  *(volatile uint64_t*)&st->last_rx_ns = now;
  st->remote_state = remote;

  if (cfg->mode == BFD_MODE_ADMIN_DOWN) {
    st->state = BFD_ADMIN_DOWN;
    st->diag = BFD_DIAG_ADMIN_DOWN;
  } else {
    if (before == BFD_ADMIN_DOWN) { // turned on again
      st->state = BFD_DOWN;
      st->diag = BFD_DIAG_NONE;
    } else if (expired) {
      st->state = BFD_DOWN;
      st->diag = BFD_DIAG_EXPIRED;
      if (before == BFD_UP) {
        ++st->downs;
      }
    }
    bfd_next_state(st, remote);
    if (st->state == BFD_UP && before != BFD_UP) {
      st->diag = BFD_DIAG_NONE;
    }
  }
  bool up = st->state == BFD_UP;

  // The intervals to send. A change while Up is announced by a Poll Sequence, and until
  // the router confirms it a lower RX interval does not shorten the detection time
  // (RFC 5880 6.8.3).
  uint32_t rx_us = cfg->interval_us;
  uint32_t tx_us = bfd_max(bfd_max(rx_us, remote_tx_us), up ? 0 : BFD_SLOWEST_START_US);
  if (!up) {
    st->poll = 0;
    st->detect_rx_us = rx_us;
  } else {
    if (tx_us != st->sent_tx_us || rx_us != st->sent_rx_us) {
      st->poll = 1;
    }
    st->detect_rx_us = bfd_max(st->detect_rx_us, rx_us);
  }
  st->detect_ns = (uint64_t)pkt->detect_mult * bfd_max(st->detect_rx_us, remote_tx_us) * 1000;

  // Answer a Poll and tell a change at once (RFC 5880 6.8.7). Otherwise not a Final,
  // which is itself an answer; not when the router wants no periodic packets (RX
  // interval 0, Demand mode); and not sooner than the router accepts them. When its RX
  // interval is not the longer one, its own pace already is the agreed one, and the
  // bound only leaves out a burst.
  bool quiet = (flags & BFD_FLAG_FINAL) != 0 || remote_rx_us == 0 ||
               ((flags & BFD_FLAG_DEMAND) != 0 && up && remote == BFD_UP && !st->poll);
  uint64_t gap_us = remote_rx_us > tx_us ? (uint64_t)remote_rx_us * 3 / 4 : tx_us / 2;
  bool polled = (flags & BFD_FLAG_POLL) != 0;
  if (!polled && st->state == before && (quiet || now - st->last_tx_ns < gap_us * 1000)) {
    return XDP_DROP;
  }
  st->last_tx_ns = now;
  st->sent_tx_us = tx_us;
  st->sent_rx_us = rx_us;

  uint8_t mac[ETH_ALEN];
  __builtin_memcpy(mac, eth->h_source, ETH_ALEN);
  __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
  __builtin_memcpy(eth->h_dest, mac, ETH_ALEN);
  ip->saddr = cfg->local_ip;
  ip->daddr = cfg->peer_ip;
  ip->ttl = 255;
  ip->id = 0;
  ip->frag_off = htons(IP_DF);
  // Bytes the packet had behind these are left as Ethernet padding.
  ip->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + BFD_CONTROL_LEN);
  compute_ip_checksum(ip);
  udp->source = cfg->src_port;
  udp->dest = htons(BFD_PORT);
  udp->len = htons(sizeof(struct udphdr) + BFD_CONTROL_LEN);
  udp->check = 0;
  pkt->vers_diag = BFD_VERSION << 5 | (st->diag & 0x1f);
  pkt->state_flags = (st->state & 3) << 6 | BFD_FLAG_CPI | (polled ? BFD_FLAG_FINAL : st->poll ? BFD_FLAG_POLL : 0);
  pkt->detect_mult = cfg->detect_mult;
  pkt->length = BFD_CONTROL_LEN;
  pkt->your_discr = pkt->my_discr;
  pkt->my_discr = cfg->my_discr;
  pkt->desired_min_tx_us = htonl(tx_us);
  pkt->required_min_rx_us = htonl(rx_us);
  pkt->required_min_echo_rx_us = 0; // no echo

  uint32_t pseudo = htonl(IPPROTO_UDP << 16 | (sizeof(struct udphdr) + BFD_CONTROL_LEN));
  int64_t sum = bpf_csum_diff(NULL, 0, (__be32*)&ip->saddr, 8, 0);
  sum = bpf_csum_diff(NULL, 0, &pseudo, sizeof(pseudo), sum);
  sum = bpf_csum_diff(NULL, 0, (__be32*)udp, sizeof(struct udphdr) + BFD_CONTROL_LEN, sum);
  uint32_t folded = (uint32_t)sum;
  folded = (folded >> 16) + (folded & 0xffff);
  folded = (folded >> 16) + (folded & 0xffff);
  uint16_t check = (uint16_t)~folded;
  udp->check = check ? check : 0xffff; // 0 means "none" (RFC 768)
  return XDP_TX;
}

SEC("xdp")
int lb_main(struct xdp_md* ctx) {
  
  void* data = (void*)(uint64_t)ctx->data;
  void* data_end = (void*)(uint64_t)ctx->data_end;

  // record packet complete size
  uint32_t pkt_size = data_end - data;
  if(pkt_size <= 1518) { // avoid out of bound
    __u64* size_counter = bpf_map_lookup_elem(&packet_size_map, &pkt_size);
    if(size_counter) {
      __sync_fetch_and_add(size_counter, 1);
    }
  }

  // Get pointer to the `stat_counters`. The stats are stored per CPU,
  // and the driver code will sum them up upon read.
  const uint32_t map_key_zero = 0;
  struct stat_counters* c =
      bpf_map_lookup_elem(&stat_counters_map, &map_key_zero);
  if (!c) {
    EXIT(XDP_PASS);
  }
  c->rx_hook_call_count++;
  c->rx_byte_total += data_end - data;

  // Get pointer to the `config`. Since the XDP prog can only access BPF maps,
  // we use an BPF map (actually a `BPF_MAP_TYPE_ARRAY`) with a single entry.
  struct lb_config* config = bpf_map_lookup_elem(&lb_config_map, &map_key_zero);
  if (!config) {
    EXIT(XDP_PASS);
  }

  if(config->flags & LB_CONFIG_FLAG_XDP_DISABLED) {
    debugk("XDP is disabled via config");
    EXIT(XDP_PASS);
  }

  // Lookup ip address and mac address to be used for the source header fields.
  struct destination_entry* src_entry =
      bpf_map_lookup_elem(&destinations_map, &map_key_zero);
  if (!src_entry) {
    EXIT(XDP_PASS);
  }

  if (data + sizeof(struct ethhdr) > data_end) {
    ++c->too_short_packet_total;
    EXIT(XDP_PASS);
  }

  struct ethhdr* eth = data;

  struct destination_entry* dest;

  uint16_t total_len;

  // What the packet is encapsulated as: the outer header is IPv4 either way.
  bool inner_v6 = false;

  if(eth->h_proto == htons(ETH_P_IP)) {
      // Check if the packet is long enough to contain the headers we need.
      if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) >
          data_end) {
        ++c->too_short_packet_total;
        EXIT(XDP_PASS);
      }
      struct iphdr* ip = (struct iphdr*)(eth + 1);
      bool plain_ip = ip->ihl == 5 && (ip->frag_off & ntohs(IP_OFFMASK)) == 0;
      uint16_t dest_port = plain_ip ? get_dest_port(ip + 1, data_end, ip->protocol) : 0;
      bool pure_syn = plain_ip && is_pure_syn(ip + 1, data_end, ip->protocol);
      if (!count_path_probe_reply(ip, data_end, config->vip_address, src_entry->ip_address)) {
        count_src_ip((uint8_t*)&ip->saddr, 4, ip->protocol,dest_port, pure_syn);
      }

      if (ip->version != 0x4) {
        ++c->non_ipv4_packet_total;
        EXIT(XDP_PASS);
      }
      if (config->vip_address == 0 || ip->daddr != config->vip_address) {
        int bfd = ip->ihl == 5 ? bfd_answer(eth, ip, data_end) : -1;
        if (bfd >= 0) {
          EXIT(bfd);
        }
        ++c->no_vip_match_total;
        EXIT(XDP_PASS);
      }

      // What a VIP-bound UDP datagram's QUIC long header says, counted before
      // anything below drops or routes it. A non-first fragment has no UDP
      // header, and with IP options it is not where it is looked for.
      if (ip->ihl == 5 && ip->protocol == IPPROTO_UDP && (ip->frag_off & htons(IP_OFFMASK)) == 0 &&
          (void*)(ip + 1) + sizeof(struct udphdr) <= data_end) {
        count_quic_long((const uint8_t*)&ip->saddr, false, (const struct udphdr*)(ip + 1), data_end);
      }

      // A declared source block drops what it covers that is bound for the
      // VIP, whatever the protocol, with IP options or without. Only
      // VIP-destined packets: traffic to the node's own address (its
      // management, the control plane's connection) has passed above, so a
      // block cannot cut this node off. The source was still counted
      // (count_src_ip) so the per-source view keeps showing it.
      if (source_blocked((const uint8_t*)&ip->saddr, false, c)) {
        EXIT(XDP_DROP);
      }

      // With IP options (or a header length below the least): dropped. What follows
      // expects the transport header right behind the 20 bytes, and so does netdp.
      if (ip->ihl != 5) {
        ++c->ip_option_packet_total;
        EXIT(XDP_DROP);
      }

      // VIP-destined ICMPv4. An echo request is answered here (echo-reply mode) or
      // dropped: the VIP is not assigned on this host, so passing it to the kernel
      // would just be a wasted round-trip to the same no-response. A Fragmentation
      // Needed is encapsulated to the destination whose connection it is about.
      // Handled apart from handle_transport, which balances TCP and UDP only.
      if (ip->protocol == IPPROTO_ICMP) {
        if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct icmphdr) > data_end) {
          ++c->too_short_packet_total;
          EXIT(XDP_DROP);
        }
        struct icmphdr* icmp = (struct icmphdr*)(ip + 1);
        if (icmp->type == ICMP_ECHO && (config->flags & LB_CONFIG_FLAG_ICMP_ECHO_REPLY) && answerable_v4(ip->saddr)) {
          send_icmp_echo_reply(ctx, config);
          ++c->icmp_echo_reply_total;
          EXIT(XDP_TX);
        }
        // Of the rest (echo not to be answered, any other type) only a
        // Fragmentation Needed goes on; the kernel has no VIP, so it cannot answer.
        bool frag_needed = icmp->type == ICMP_DEST_UNREACH && icmp->code == ICMP_FRAG_NEEDED;
        dest = frag_needed ? frag_needed_dest(ip, data_end, config) : NULL;
        if (!dest) {
          if (frag_needed) {
            count_frag_needed(FRAG_NEEDED_DROPPED);
          }
          ++c->icmp_dropped_total;
          EXIT(XDP_DROP);
        }
        count_frag_needed(FRAG_NEEDED_FORWARDED);
        total_len = ntohs(ip->tot_len);
        goto encap;
      }

      // A non-first fragment carries no TCP/UDP header, so its port cannot be
      // checked (handle_transport would read payload bytes as the ports). With
      // the port filter on it is dropped, so a fragmented datagram does not get
      // through even on an allowed port (unfiltered, such a fragment is hashed on
      // payload bytes and rarely reaches the right node either). The first
      // fragment, which has the ports, is filtered like any packet.
      if ((ip->frag_off & htons(IP_OFFMASK)) != 0 && (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP) &&
          port_filter_enforced(config, false)) {
        count_port_filter_drop(ip->protocol);
        EXIT(XDP_DROP);
      }

      // The VIP in port_route_map's key form: v4-mapped (::ffff:a.b.c.d).
      uint8_t vip16[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
      __builtin_memcpy(&vip16[12], &ip->daddr, 4);
      int err = handle_transport(ctx, htons(ETH_P_IP), &dest,ip + 1,(uint8_t*)&ip->saddr, vip16, sizeof(struct ethhdr) + sizeof(struct iphdr), ip->protocol, config, c);
      if(err != XDP_TX) {
        return err; // if not XDP_TX, we should not continue
      }
      total_len = ntohs(ip->tot_len);
  }
  else if(eth->h_proto == htons(ETH_P_IPV6)) {
      // Check if the packet is long enough to contain the headers we need.
      if (data + sizeof(struct ethhdr) + sizeof(struct ipv6hdr)  >
          data_end) {
        ++c->too_short_packet_total;
        EXIT(XDP_PASS);
      }
      struct ipv6hdr* ipv6 = (struct ipv6hdr*)(eth + 1);
      uint16_t dest_port = get_dest_port(ipv6 + 1, data_end, ipv6->nexthdr);
      count_src_ip((uint8_t*)&ipv6->saddr, 6, ipv6->nexthdr, dest_port, is_pure_syn(ipv6 + 1, data_end, ipv6->nexthdr));

      if ((IPV6_VFC(ipv6) & IPV6_VERSION_MASK) != IPV6_VERSION) {
        ++c->non_ipv6_packet_total;
        EXIT(XDP_PASS);
      }
      if (ipv6_addr_is_zero(config->vipv6_address) || !ipv6_addr_equal(ipv6->daddr.s6_addr, config->vipv6_address)) {
        ++c->no_vip_match_total;
        EXIT(XDP_PASS);
      }

      // The QUIC long header of a VIP-bound UDP datagram, as for IPv4.
      if (ipv6->nexthdr == IPPROTO_UDP && (void*)(ipv6 + 1) + sizeof(struct udphdr) <= data_end) {
        count_quic_long(ipv6->saddr.s6_addr, true, (const struct udphdr*)(ipv6 + 1), data_end);
      }

      // Neighbor discovery about the VIP is left to the kernel, as ARP is, and like ARP
      // also from a blocked source: a block that covers the router must not cost the
      // router its neighbor entry. A hop limit of 255 says that it comes from this link
      // (RFC 4861 7.1), so no source further away gets around its block.
      if (ipv6->nexthdr == IPPROTO_ICMPV6 && ipv6->hop_limit == 255) {
        struct icmp6hdr* nd = (struct icmp6hdr*)(ipv6 + 1);
        if ((void*)(nd + 1) <= data_end &&
            (nd->icmp6_type == NDISC_NEIGHBOUR_SOLICITATION || nd->icmp6_type == NDISC_NEIGHBOUR_ADVERTISEMENT)) {
          EXIT(XDP_PASS);
        }
      }

      // Source blocks, as for IPv4 (VIP-destined only, whatever the protocol).
      if (source_blocked(ipv6->saddr.s6_addr, true, c)) {
        EXIT(XDP_DROP);
      }

      // VIP-destined ICMPv6, as for IPv4: an echo request is answered or dropped, a
      // Packet Too Big is encapsulated to the destination whose connection it is
      // about, and the rest is dropped.
      if (ipv6->nexthdr == IPPROTO_ICMPV6) {
        struct icmp6hdr* icmp = (struct icmp6hdr*)(ipv6 + 1);
        if ((void*)(icmp + 1) > data_end) {
          ++c->too_short_packet_total;
          EXIT(XDP_DROP);
        }
        if (icmp->icmp6_type == ICMPV6_ECHO_REQUEST && (config->flags & LB_CONFIG_FLAG_ICMP_ECHO_REPLY_V6) &&
            answerable_v6(ipv6->saddr.s6_addr)) {
          send_icmp6_echo_reply(eth, ipv6, icmp, config);
          ++c->icmp_echo_reply_total;
          EXIT(XDP_TX);
        }
        bool too_big = icmp->icmp6_type == ICMPV6_PKT_TOOBIG;
        dest = too_big ? packet_too_big_dest(ipv6, data_end, config) : NULL;
        if (!dest) {
          if (too_big) {
            count_frag_needed(FRAG_NEEDED_DROPPED);
          }
          ++c->icmp_dropped_total;
          EXIT(XDP_DROP);
        }
        count_frag_needed(FRAG_NEEDED_FORWARDED);
        total_len = ntohs(ipv6->payload_len) + sizeof(struct ipv6hdr);
        inner_v6 = true;
        goto encap;
      }

      int err = handle_transport(ctx, htons(ETH_P_IPV6), &dest, ipv6 + 1, (uint8_t*)&ipv6->saddr, config->vipv6_address, sizeof(struct ethhdr) + sizeof(struct ipv6hdr), ipv6->nexthdr, config, c);
      if(err != XDP_TX) {
        return err; // if not XDP_TX, we should not continue
      }
      total_len = ntohs(ipv6->payload_len) + sizeof(struct ipv6hdr);
      inner_v6 = true;
  }
  else if(eth->h_proto == htons(ETH_P_ARP)) {
      // ARP packet, just pass
      ++c->arp_packet_total;
      EXIT(XDP_PASS);
  }
  else {
    debugk("ASSERTION FAILURE: ether_type %x is not supported", eth->h_proto);
    ++c->non_supported_proto_packet_total;
    return XDP_PASS; // not supported ether type, just pass the packet
  }



encap:
  debugk("dest ip=%pI4", &dest->ip_address);
  debugk("dest mac=%02x:%02x:%02x", dest->mac_address[0], dest->mac_address[1], dest->mac_address[2]);
  debugk("         %02x:%02x:%02x", dest->mac_address[3], dest->mac_address[4], dest->mac_address[5]);

  // check for bug. see bug_2026_01_13.md for details
  if(dest->ip_address == 0) {
    debugk("ASSERTION FAILURE: dest ip address is 0");
    ++c->buggy_dest_ip_zero_total;
    EXIT(XDP_DROP);
  }

  // calculate encapsulation size
  int current_data_len = ctx->data_end - ctx->data;
  uint16_t encap_size = current_data_len + sizeof(struct iphdr) - sizeof(struct ethhdr);
  if(ETH_ZLEN > encap_size) {
    encap_size = ETH_ZLEN;
  }
  debugk("encap_size=%d", encap_size);
  if(encap_size > config->mtu) {
    debugk("encap_size %d > mtu %d, sending ICMP too big", encap_size, config->mtu);
    ++c->mtu_exceeded_total;
    if (!(inner_v6 ? send_packet_too_big(ctx, config) : send_mtu_exceeded(ctx, config))) {
      EXIT(XDP_DROP);
    }
    EXIT(XDP_TX);
  }


  // make room for the additional IP header (IPIP encapsulation)
  if (bpf_xdp_adjust_head(ctx, -(int)sizeof(struct iphdr))) {
    ++c->failed_adjust_head_total;
    EXIT(XDP_DROP);
  }

  // make verifier happy - this is guaranteed by the `bpf_xdp_adjust_head`
  // success, but the verifier is not currently smart enough to know that.
  if (ctx->data + sizeof(struct ethhdr) + sizeof(struct iphdr) >
      ctx->data_end) {
    debugk("NOT REACHED!!!");
    EXIT(XDP_DROP);
  }

  // Construct new eth header - the encap packet is from the LB to the
  // destination cache node.
  eth = (void*)(uint64_t)ctx->data;
  eth->h_proto = htons(ETH_P_IP);

  memcpy(eth->h_source, src_entry->mac_address, sizeof(src_entry->mac_address));
  memcpy(eth->h_dest, dest->mac_address, sizeof(dest->mac_address));

  // Construct the IPIP header.
  struct iphdr* ip2 = (void*)(eth + 1);

  ip2->version = 4;
  ip2->ihl = 0x5;
  ip2->tos = 0;
  ip2->tot_len = htons(total_len + sizeof(struct iphdr));
  ip2->id = 0; // zeroed
  ip2->frag_off = htons(IP_DF);
  ip2->ttl = 64;
  // IPv4 in IPv4 is protocol 4 (RFC 2003), IPv6 in IPv4 is 41 (RFC 4213 3.5): the
  // receiver reads the inner header by it, not by the version nibble.
  ip2->protocol = inner_v6 ? IPPROTO_IPV6 : IPPROTO_IPIP;
  ip2->check = 0;
  ip2->saddr = src_entry->ip_address;
  ip2->daddr = dest->ip_address;

  // Calculate the checksum of the IPIP header.
  compute_ip_checksum(ip2);

  // Drop the Ethernet padding the original frame carried, if any: exactly the
  // bytes past the encapsulated IP packet. A NIC pads a short frame to ETH_ZLEN,
  // but a veth does not, so assuming ETH_ZLEN (as this used to) cut an unpadded
  // short packet — an option-less TCP ACK, a small UDP datagram — below its own
  // IP length, and the receiver dropped it as invalid.
  long padding = (long)(ctx->data_end - ctx->data) -
                    (long)(sizeof(struct ethhdr) + sizeof(struct iphdr) + total_len);
  if (padding > 0) {
    if (bpf_xdp_adjust_tail(ctx, -padding)) {
      ++c->failed_adjust_tail_total;
      debugk("ASSERTION FAILURE: failed to adjust tail for padding");
      EXIT(XDP_DROP);
    }
  }
  

  // Redirect the packet to the destination.
  // FIXME: depending on encap_size, it is possible that the encaped needs
  // padding back again too.
  EXIT(XDP_TX);
}

// see DEBUG_LB_MAIN
#undef debugk

char _license[] SEC("license") = "Dual BSD/GPL";
