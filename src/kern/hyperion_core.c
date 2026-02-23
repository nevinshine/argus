// Base types required for BPF and standard defs
#include <linux/bpf.h>
#include <linux/types.h>

// BPF helpers and specific networking headers
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

// --- ARGUS M5 MAPS ---

// 1. Emergency Mode Switch (0 = Normal, 1 = Triage)
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, 1);
} triage_mode SEC(".maps");

// 2. VIP Whitelist (Stores verified Rescue App IPs)
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, __u8);
  __uint(max_entries, 1024);
} vip_whitelist SEC(".maps");

// Define the Token Bucket State
struct tb_state {
  __u64 last_updated;
  __u32 tokens;
};

// 2b. Rate Limiter State (Token Bucket per VIP)
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u32);
  __type(value, struct tb_state);
  __uint(max_entries, 1024);
} vip_rl_state SEC(".maps");

// 3. Telemetry Stats (Key 0 = Passed, Key 1 = Dropped)
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 2);
} triage_stats SEC(".maps");

// --- END ARGUS MAPS ---

struct cursor {
  void *pos;
  void *end;
};

// Generic UDP header to avoid weird linux/udp.h conflicts
struct generic_udphdr {
  __be16 source;
  __be16 dest;
  __be16 len;
  __sum16 check;
};

SEC("xdp")
int hyperion_filter(struct xdp_md *ctx) {
  struct cursor c;
  struct ethhdr *eth;
  struct iphdr *ip;
  struct generic_udphdr *udp;
  __u32 mode_key = 0;
  __u32 *is_emergency;
  __u32 src_ip;
  __u8 *is_vip_src;
  __u64 now;
  struct tb_state *tb;
  struct tb_state new_tb;
  __u32 stat_key;
  __u64 *counter;

  c.pos = (void *)(long)ctx->data;
  c.end = (void *)(long)ctx->data_end;

  // 1. Ethernet Header
  eth = c.pos;
  if ((void *)(eth + 1) > c.end)
    return XDP_PASS;

  // Allow ARP natively
  if (eth->h_proto == bpf_htons(ETH_P_ARP))
    return XDP_PASS;

  // Advance cursor past Ethernet header to L3
  c.pos = (void *)(eth + 1);

  // Handle IPv6 or IP (Basic check)
  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr *ipv6 = c.pos;
    if ((void *)(ipv6 + 1) > c.end)
      return XDP_PASS;
    c.pos = (void *)(ipv6 + 1);
    // For MVP V2, we just extract the lower 32-bits of the source address for
    // our map This is a naive hash for IPv6 but works for extreme flood
    // filtering demo
    src_ip = ipv6->saddr.in6_u.u6_addr32[3];

    // Allow ICMPv6
    if (ipv6->nexthdr == IPPROTO_ICMPV6)
      return XDP_PASS;

  } else {
    // 2. IPv4 Header
    ip = c.pos;
    if ((void *)(ip + 1) > c.end)
      return XDP_PASS;
    if (ip->ihl < 5)
      return XDP_PASS;
    c.pos = (void *)ip + (ip->ihl * 4);
    src_ip = ip->saddr;

    // Allow DHCP (UDP ports 67, 68)
    if (ip->protocol == IPPROTO_UDP) {
      udp = c.pos;
      if ((void *)(udp + 1) <= c.end) {
        if (udp->dest == bpf_htons(67) || udp->dest == bpf_htons(68) ||
            udp->source == bpf_htons(67) || udp->source == bpf_htons(68)) {
          return XDP_PASS;
        }
      }
    }
  }

  // ==========================================
  // ARGUS: HARDWARE-LEVEL DIGITAL TRIAGE LOGIC
  // ==========================================
  is_emergency = bpf_map_lookup_elem(&triage_mode, &mode_key);

  // If Emergency Mode is active (1)
  if (is_emergency && *is_emergency == 1) {

    // ONLY check if the SOURCE is verified. Do not trust the destination.
    is_vip_src = bpf_map_lookup_elem(&vip_whitelist, &src_ip);

    if (is_vip_src && *is_vip_src == 1) {
// 4. Implement Token Bucket rate limiting for VIP flows (Burst up to 50, 1000
// pkt/s refill)
#define MAX_TOKENS 50
#define REFILL_RATE_NS 1000000 // 1 token per 1ms

      now = bpf_ktime_get_ns();
      tb = bpf_map_lookup_elem(&vip_rl_state, &src_ip);
      new_tb = (struct tb_state){0}; // Initialize new_tb

      if (tb) {
        __u64 delta = now - tb->last_updated;
        __u32 generated_tokens = delta / REFILL_RATE_NS;

        new_tb.tokens = tb->tokens + generated_tokens;
        if (new_tb.tokens > MAX_TOKENS)
          new_tb.tokens = MAX_TOKENS;

        if (new_tb.tokens > 0) {
          new_tb.tokens -= 1;
          new_tb.last_updated = now;
          bpf_map_update_elem(&vip_rl_state, &src_ip, &new_tb, BPF_ANY);
        } else {
          return XDP_DROP; // Rate Limited (Bucket Empty)
        }
      } else {
        // First time seeing this VIP, give them a full bucket minus 1
        new_tb.tokens = MAX_TOKENS - 1;
        new_tb.last_updated = now;
        bpf_map_update_elem(&vip_rl_state, &src_ip, &new_tb, BPF_ANY);
      }

      // VIP RESCUE DATA: Record the Pass and let it through
      stat_key = 0; // 0 = Passed
      counter = bpf_map_lookup_elem(&triage_stats, &stat_key);
      if (counter)
        *counter += 1;
      return XDP_PASS;
    }

    // NON-ESSENTIAL DATA: Record the Drop
    stat_key = 1; // 1 = Dropped
    counter = bpf_map_lookup_elem(&triage_stats, &stat_key);
    if (counter)
      *counter += 1;

    // 5. Replace absolute XDP_DROP with RED/Bandwidth Shaping
    // TCP SYN Inspection to target connection exhaustion from panic-induced
    // network floods specifically
    if (eth->h_proto == bpf_htons(ETH_P_IP) && ip->protocol == IPPROTO_TCP) {
      struct tcphdr *tcp = c.pos;
      if ((void *)(tcp + 1) <= c.end) {
        // Drop TCP SYNs aggressively during triage (97% drop rate)
        if (tcp->syn) {
          if ((bpf_get_prandom_u32() & 0x1F) == 0) {
            return XDP_PASS;
          }
          return XDP_DROP;
        }
      }
    }

    // Pass ~3% of general noise traffic using ultra-fast bitwise AND instead of
    // modulo
    if ((bpf_get_prandom_u32() & 0x1F) == 0) {
      return XDP_PASS;
    }

    return XDP_DROP;
  }
  // ==========================================

  // Allow ICMP when not in Emergency Mode
  if (eth->h_proto == bpf_htons(ETH_P_IP) && ip->protocol == IPPROTO_ICMP)
    return XDP_PASS;

  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
