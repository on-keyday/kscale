// kscale packet observation: record the head of every packet whose source is on
// the watchlist, so what a suspicious sender does (TCP options, TTL, window) can
// be read packet by packet. Loaded and fed by observer/capture (Go); an agent
// reads the ring buffer and writes the records out.
//
//   capture_tcx            (tcx ingress, ahead of netdp on the bound NIC)
//     match on the source address; always returns TCX_NEXT, so the programs
//     after it decide the packet exactly as they would without it.
//
//   capture_hook_{aborted,drop,pass,tx}   (xdpcap hook of l4lb's XDP, one per
//     XDP action: the hook map is indexed by action and a tail call does not
//     return, so each program returns the action it is installed for)
//     match on the source or the destination: l4lb answers some packets in
//     place (ICMP echo reply, frag-needed), and by the time the hook runs the
//     watched address has moved to the destination.
//
// Parse: Ethernet -> IPv4 / IPv6. An IPv4 or IPv6 packet carrying IP (protocol 4
// or 41) is matched on the inner header: l4lb sends to popcache / workload in
// IPIP, so the outer source is l4lb. An older l4lb object wraps an inner IPv6
// packet in IPv4 with protocol 4 as well, so the inner version is read from its
// version nibble, not from the protocol number. IPv6 extension headers are not walked.
// If the inner header is not there (a later fragment, a truncated packet), the
// outer header is matched.
//
// A watched packet is counted (matched, and per watchlist entry), passed through
// a per-CPU token bucket (rate_limited when empty), and recorded: a ring buffer
// record of exactly sizeof(struct capture_record) + cfg_snaplen bytes holding
// the first min(packet length, cfg_snaplen) bytes of the frame. A failure to
// record is counted and changes nothing else.
//
// Cost for a packet that is not watched: one parse with bpf_*_load_bytes (the
// Ethernet type, 20 bytes of IP header, 40 more for IPv6, the same again for an
// inner header) and one LPM lookup (two in the hook programs: source, then
// destination). The parse copies headers onto the stack instead of reading the
// packet directly: the same code serves XDP and tc, a non-linear skb needs no
// pull, and no variable packet offset is left for the verifier to bound.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/types.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#ifndef TCX_NEXT
#define TCX_NEXT -1
#endif

#define IP_OFFSET 0x1FFF
#define NSEC_PER_SEC 1000000000ULL

// Configuration, fixed when the object is loaded (the loader rewrites these
// before load; the verifier reads them as constants, which is what lets the
// ring buffer record be exactly snaplen long). The defaults mirror the Go side.
volatile const __u32 cfg_snaplen = 160;      // bytes copied per packet, 1..capture.MaxSnaplen
volatile const __u64 cfg_rate = 200;         // records per second, per CPU
volatile const __u64 cfg_burst = 200;        // bucket size, per CPU

// A watchlist key: an IPv6 address, IPv4 as ::ffff:a.b.c.d (prefix + 96).
struct watch_key {
  __u32 prefixlen;
  __u32 addr[4];  // network order
};

// A watchlist entry: its index into capture_entry_matched, and the generation
// the loader gave it. The record carries both, so an index the loader has
// since given to another prefix is not mistaken for that prefix.
struct watch_val {
  __u32 index;
  __u32 gen;
};

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, 4096);  // the loader sets it to Config.MaxWatch
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, struct watch_key);
  __type(value, struct watch_val);
} capture_watchlist SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 4096);  // = capture_watchlist's max_entries
  __type(key, __u32);
  __type(value, __u64);
} capture_entry_matched SEC(".maps");

enum counter {
  C_MATCHED,       // on the watchlist
  C_CAPTURED,      // recorded
  C_RATE_LIMITED,  // matched, but the token bucket was empty (not recorded)
  C_RINGBUF_FULL,  // matched, but the ring buffer had no room (not recorded)
  C_LOAD_ERR,      // matched, but copying the packet failed (not recorded)
  C_MAX,
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, C_MAX);
  __type(key, __u32);
  __type(value, __u64);
} capture_counters SEC(".maps");

// Token bucket, one per CPU. tokens is in token-nanoseconds (one token is
// NSEC_PER_SEC) so a refill needs no division; last = 0 means never used.
struct bucket {
  __u64 tokens;
  __u64 last;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct bucket);
} capture_bucket SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);  // the loader sets it to Config.RingBytes
} capture_ring SEC(".maps");

enum point {
  POINT_TCX_INGRESS = 1,
  POINT_XDP_HOOK = 2,
};

enum matched_on {
  MATCH_SRC = 1,
  MATCH_DST = 2,
};

// One record in capture_ring; cfg_snaplen bytes of frame follow it, of which
// cap_len are valid.
struct capture_record {
  __u64 ts_ns;        // bpf_ktime_get_ns (CLOCK_MONOTONIC)
  __u32 ifindex;      // the device the packet arrived on
  __u32 orig_len;     // the frame's length
  __u32 cap_len;      // bytes copied after the header (<= cfg_snaplen)
  __u32 entry;        // index of the watchlist entry that matched
  __u8 point;         // enum point
  __u8 action;        // XDP action the hook ran for (POINT_XDP_HOOK), else 0
  __u8 matched_on;    // enum matched_on
  __u8 pad;
  __u32 gen;          // generation of that entry
};

static __always_inline void count(__u32 c) {
  __u64 *v = bpf_map_lookup_elem(&capture_counters, &c);
  if (v) *v += 1;
}

// LOAD copies len bytes at off of the packet into to. xdp is a constant at each
// call site, so only one of the helpers is left after inlining.
#define LOAD(ctx, xdp, off, to, len)                                  \
  ((xdp) ? bpf_xdp_load_bytes((struct xdp_md *)(ctx), (off), (to), (len)) \
         : bpf_skb_load_bytes((ctx), (off), (to), (len)))

static __always_inline void key_v4(struct watch_key *k, __u32 addr) {
  k->prefixlen = 128;
  k->addr[0] = 0;
  k->addr[1] = 0;
  k->addr[2] = bpf_htonl(0xffff);
  k->addr[3] = addr;
}

static __always_inline void key_v6(struct watch_key *k, const struct in6_addr *a) {
  k->prefixlen = 128;
  __builtin_memcpy(k->addr, a, 16);
}

// parse_ip reads the IP header at off into src/dst. It returns the protocol it
// carries (IPPROTO_IPIP / IPPROTO_IPV6 only when there is an inner header to
// look at) and sets *inner_off to where that inner header starts; -1 when there
// is no IP header at off.
static __always_inline int parse_ip(void *ctx, const int xdp, __u32 off, struct watch_key *src,
                                    struct watch_key *dst, __u32 *inner_off) {
  // An IPv4 header's length is less than an IPv6 header's: read that much
  // first and tell the two apart by the version nibble.
  struct iphdr ip;
  if (LOAD(ctx, xdp, off, &ip, sizeof(ip))) return -1;
  if (ip.version == 4) {
    if (ip.ihl < 5) return -1;
    key_v4(src, ip.saddr);
    key_v4(dst, ip.daddr);
    *inner_off = off + ip.ihl * 4;
    if (ip.frag_off & bpf_htons(IP_OFFSET)) return 0;  // a later fragment: no inner header
    return ip.protocol;
  }
  if (ip.version == 6) {
    struct ipv6hdr ip6;
    if (LOAD(ctx, xdp, off, &ip6, sizeof(ip6))) return -1;
    key_v6(src, &ip6.saddr);
    key_v6(dst, &ip6.daddr);
    *inner_off = off + sizeof(ip6);
    return ip6.nexthdr;
  }
  return -1;
}

// parse fills src/dst with the addresses to match: the inner header's for IP in
// IP, else the (outer) IP header's. -1 if the frame is not IPv4 / IPv6.
static __always_inline int parse(void *ctx, const int xdp, struct watch_key *src,
                                 struct watch_key *dst) {
  __u16 proto;
  if (LOAD(ctx, xdp, offsetof(struct ethhdr, h_proto), &proto, sizeof(proto))) return -1;
  if (proto != bpf_htons(ETH_P_IP) && proto != bpf_htons(ETH_P_IPV6)) return -1;
  __u32 inner = 0;
  int carried = parse_ip(ctx, xdp, ETH_HLEN, src, dst, &inner);
  if (carried < 0) return -1;
  if (carried == IPPROTO_IPIP || carried == IPPROTO_IPV6) {
    struct watch_key isrc, idst;
    __u32 unused;
    if (parse_ip(ctx, xdp, inner, &isrc, &idst, &unused) >= 0) {
      *src = isrc;
      *dst = idst;
    }
  }
  return 0;
}

static __always_inline int take_token(__u64 now) {
  __u32 k = 0;
  struct bucket *b = bpf_map_lookup_elem(&capture_bucket, &k);
  if (!b) return 0;
  __u64 rate = cfg_rate, cap = cfg_burst * NSEC_PER_SEC;
  // A full refill takes cap / rate ns; past that (or on first use) the bucket
  // is full, which also keeps elapsed * rate below cap (no overflow).
  __u64 elapsed = now - b->last;
  if (b->last == 0 || elapsed >= cap / rate) {
    b->tokens = cap;
  } else {
    b->tokens += elapsed * rate;
    if (b->tokens > cap) b->tokens = cap;
  }
  b->last = now;
  if (b->tokens < NSEC_PER_SEC) return 0;
  b->tokens -= NSEC_PER_SEC;
  return 1;
}

static __always_inline void observe(void *ctx, const int xdp, __u8 point, __u8 action,
                                    const int match_dst) {
  struct watch_key src, dst;
  if (parse(ctx, xdp, &src, &dst)) return;
  __u8 on = MATCH_SRC;
  struct watch_val *entry = bpf_map_lookup_elem(&capture_watchlist, &src);
  if (!entry && match_dst) {
    on = MATCH_DST;
    entry = bpf_map_lookup_elem(&capture_watchlist, &dst);
  }
  if (!entry) return;
  __u32 idx = entry->index, gen = entry->gen;

  count(C_MATCHED);
  __u64 *em = bpf_map_lookup_elem(&capture_entry_matched, &idx);
  if (em) *em += 1;

  __u64 now = bpf_ktime_get_ns();
  if (!take_token(now)) {
    count(C_RATE_LIMITED);
    return;
  }

  __u32 snap = cfg_snaplen;
  struct capture_record *rec = bpf_ringbuf_reserve(&capture_ring, sizeof(*rec) + snap, 0);
  if (!rec) {
    count(C_RINGBUF_FULL);
    return;
  }
  __u32 len, ifindex;
  if (xdp) {
    struct xdp_md *x = ctx;
    len = bpf_xdp_get_buff_len(x);
    ifindex = x->ingress_ifindex;
  } else {
    struct __sk_buff *skb = ctx;
    len = skb->len;
    ifindex = skb->ifindex;
  }
  __u32 cap = len;
  if (cap > snap) cap = snap;
  rec->ts_ns = now;
  rec->ifindex = ifindex;
  rec->orig_len = len;
  rec->cap_len = cap;
  rec->entry = idx;
  rec->gen = gen;
  rec->point = point;
  rec->action = action;
  rec->matched_on = on;
  rec->pad = 0;
  // parse read an IP header, so the frame is longer than ETH_HLEN. The check
  // shows the verifier cap > 0 (load_bytes' length) on any kernel; a != 0 test
  // narrows the range only on newer verifiers.
  if (cap < ETH_HLEN || LOAD(ctx, xdp, 0, (void *)(rec + 1), cap)) {
    bpf_ringbuf_discard(rec, 0);
    count(C_LOAD_ERR);
    return;
  }
  bpf_ringbuf_submit(rec, 0);
  count(C_CAPTURED);
}

SEC("tc")
int capture_tcx(struct __sk_buff *skb) {
  observe(skb, 0, POINT_TCX_INGRESS, 0, 0);
  return TCX_NEXT;
}

// One hook program per XDP action, each returning the action it stands for.
#define HOOK(name, act)                         \
  SEC("xdp")                                    \
  int capture_hook_##name(struct xdp_md *ctx) { \
    observe(ctx, 1, POINT_XDP_HOOK, act, 1);    \
    return act;                                 \
  }

HOOK(aborted, XDP_ABORTED)
HOOK(drop, XDP_DROP)
HOOK(pass, XDP_PASS)
HOOK(tx, XDP_TX)

char _license[] SEC("license") = "GPL";
