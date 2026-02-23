// go:build ignore

// Base types required for BPF and standard defs
#include <linux/bpf.h>
#include <linux/types.h>

// BPF helpers and specific networking headers
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#define MAX_ENTRIES_BINDING 1024
#define MAX_ENTRIES_FLOWS 100000 // Conservative sizing to prevent LRU thrashing
#define MAX_ENTRIES_SERVICE 4096

// QoS Tiers
#define TIER_0_CONTROL 0
#define TIER_1_RESCUE 1
#define TIER_2_INFRA 2
#define TIER_3_CIVILIAN 3

#define WINDOW_NS 1000000000ULL       // 1 second
#define MAX_REFILL_DELTA 100000000ULL // 100ms

// Data Structures

struct identity_binding {
  __u8 expected_mac[ETH_ALEN];
  __u8 _pad1[2]; // Explicit padding for 4-byte alignment of ifindex
  __u32 expected_ifindex;
  __u8 base_tier;
  __u8 _pad2[3]; // Explicit tail padding to match Go struct layout
};

// 5-tuple key for Exact match & Flow state (naturally aligned, no packed)
struct flow_key {
  __u32 src_ip;
  __u32 dst_ip;
  __u16 src_port;
  __u16 dst_port;
  __u8 protocol;
  __u8 _pad[3]; // Natural alignment to 16 bytes
};

struct flow_metrics {
  __u64 bytes_in_window;
  __u64 window_id;
};

struct bucket_state {
  __s64 tokens;
  __u64 last_update;
  __u64 rate_bytes_per_sec;
  __u64 capacity;
};

struct lpm_ip_key {
  __u32 prefixlen;
  __u8 addr[4];
};

// ==========================================
// eBPF Maps
// ==========================================

// 1. Anti-Spoofing Identity Map
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_BINDING);
  __type(key, __u32); // src_ip
  __type(value, struct identity_binding);
} binding_map SEC(".maps");

// 2. Hierarchical QoS Classification Maps
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_SERVICE);
  __type(key, struct flow_key); // Exact 5-tuple
  __type(value, __u8);          // tier
} service_exact_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES_SERVICE);
  __type(key, __u16);  // dst_port
  __type(value, __u8); // tier
} port_policy_map SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, MAX_ENTRIES_SERVICE);
  __type(key, struct lpm_ip_key); // dst_ip subnet
  __type(value, __u8);            // tier
  __uint(map_flags, BPF_F_NO_PREALLOC);
} subnet_policy_map SEC(".maps");

// 3. Flow State & Fairness Map
struct {
  __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
  __uint(max_entries, MAX_ENTRIES_FLOWS);
  __type(key, struct flow_key);
  __type(value, struct flow_metrics);
} flow_state_map SEC(".maps");

// 4. Token Bucket Shapers
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 4); // 4 Tiers
  __type(key, __u32);     // tier_level
  __type(value, struct bucket_state);
} token_bucket_map SEC(".maps");

// 5. Global Queue Pressure Feedback (from Userspace)
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32); // load_factor (0-100)
} system_load_map SEC(".maps");

// 6. Emergency Mode Switch (0 = Normal, 1 = Triage)
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, __u32);
  __type(value, __u32);
  __uint(max_entries, 1);
} triage_mode SEC(".maps");

// 7. Telemetry Stats (Key 0 = Passed, Key 1 = Dropped)
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, __u32);
  __type(value, __u64);
  __uint(max_entries, 2);
} triage_stats SEC(".maps");

// ==========================================
// Main XDP Program
// ==========================================

static __always_inline void record_stat(__u32 key) {
  __u64 *counter = bpf_map_lookup_elem(&triage_stats, &key);
  if (counter) {
    *counter += 1;
  }
}

SEC("xdp")
int hyperion_filter_v2(struct xdp_md *ctx) {
  void *data_end = (void *)(long)ctx->data_end;
  void *data = (void *)(long)ctx->data;
  struct ethhdr *eth = data;

  // Packet Bytes calculation (for Shaping)
  __u32 packet_bytes = data_end - data;

  // 1. Ethernet Header Parsing
  if ((void *)(eth + 1) > data_end)
    return XDP_PASS;

  // Allow ARP natively immediately
  if (eth->h_proto == bpf_htons(ETH_P_ARP))
    return XDP_PASS;

  // Check Triage Mode
  __u32 mode_key = 0;
  __u32 *is_emergency = bpf_map_lookup_elem(&triage_mode, &mode_key);
  if (!is_emergency || *is_emergency == 0) {
    return XDP_PASS; // Normal Mode, exit early
  }

  // 2. IP Header Parsing
  if (eth->h_proto != bpf_htons(ETH_P_IP)) {
    record_stat(1);
    return XDP_DROP; // Drop Non-IPv4 during Triage (simplified for MVP V2)
  }

  struct iphdr *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > data_end) {
    record_stat(1);
    return XDP_DROP;
  }

  if (ip->ihl < 5) {
    record_stat(1);
    return XDP_DROP;
  }

  void *transport_header = (void *)ip + (ip->ihl * 4);

  // Extract 5-Tuple
  struct flow_key fkey = {0};
  fkey.src_ip = ip->saddr;
  fkey.dst_ip = ip->daddr;
  fkey.protocol = ip->protocol;

  if (ip->protocol == IPPROTO_TCP) {
    struct tcphdr *tcp = transport_header;
    if ((void *)(tcp + 1) <= data_end) {
      fkey.src_port = tcp->source;
      fkey.dst_port = tcp->dest;
    }
  } else if (ip->protocol == IPPROTO_UDP) {
    struct udphdr *udp = transport_header;
    if ((void *)(udp + 1) <= data_end) {
      fkey.src_port = udp->source;
      fkey.dst_port = udp->dest;

      // Allow DHCP during triage natively
      if (udp->dest == bpf_htons(67) || udp->dest == bpf_htons(68) ||
          udp->source == bpf_htons(67) || udp->source == bpf_htons(68)) {
        return XDP_PASS;
      }
    }
  }

  // ==========================================
  // Phase 1: Identity Binding Verification (Anti-Spoofing)
  // ==========================================
  struct identity_binding *binding =
      bpf_map_lookup_elem(&binding_map, &fkey.src_ip);
  __u8 effective_tier = TIER_3_CIVILIAN; // Default to lowest tier

  if (binding) {
    // Strict Anti-Spoofing Check
    int mac_match = 1;
#pragma unroll
    for (int i = 0; i < 6; i++) {
      if (binding->expected_mac[i] != eth->h_source[i]) {
        mac_match = 0;
        break;
      }
    }

    if (!mac_match || binding->expected_ifindex != ctx->ingress_ifindex) {
      // SPOOF DETECTED: Claims VIP IP but uses wrong MAC or wrong physical
      // interface
      record_stat(1);
      return XDP_DROP;
    }

    // Allowed by binding map. Use the base tier from the binding.
    effective_tier = binding->base_tier;
  }

  // ==========================================
  // Phase 2: Hierarchical QoS Classification
  // ==========================================

  // Exact Map Matching
  __u8 *service_tier = bpf_map_lookup_elem(&service_exact_map, &fkey);
  if (service_tier) {
    effective_tier = *service_tier;
  } else {
    // Fallback: Port Map Matching
    __u8 *port_tier = bpf_map_lookup_elem(&port_policy_map, &fkey.dst_port);
    if (port_tier) {
      effective_tier = *port_tier;
    } else {
      // Fallback: Subnet Map Matching (LPM)
      struct lpm_ip_key lpm_key = {.prefixlen = 32};
      __u32 dst_host = bpf_ntohl(fkey.dst_ip);
      __builtin_memcpy(lpm_key.addr, &dst_host, 4);
      __u8 *subnet_tier = bpf_map_lookup_elem(&subnet_policy_map, &lpm_key);
      if (subnet_tier) {
        effective_tier = *subnet_tier;
      }
    }
  }

  // Tier 0 Control bypasses all shaping
  if (effective_tier == TIER_0_CONTROL) {
    record_stat(0);
    return XDP_PASS;
  }

  // ==========================================
  // Phase 3: Flow-Aware Fairness
  // ==========================================
  __u64 now = bpf_ktime_get_ns();
  __u64 current_window_id = now / WINDOW_NS;

  struct flow_metrics *flow = bpf_map_lookup_elem(&flow_state_map, &fkey);

  if (flow) {
    // In-place update for PERCPU maps — no copy+update needed
    if (flow->window_id != current_window_id) {
      flow->bytes_in_window = 0;
      flow->window_id = current_window_id;
    }

    flow->bytes_in_window += packet_bytes;

    // Enforce max bytes limits per tier
    __u64 max_bytes_allowed = 1000000; // 1MB for civilian
    if (effective_tier == TIER_1_RESCUE)
      max_bytes_allowed = 20000000; // 20MB
    if (effective_tier == TIER_2_INFRA)
      max_bytes_allowed = 5000000; // 5MB

    if (flow->bytes_in_window > max_bytes_allowed) {
      // Demote greedy flow
      if (effective_tier < TIER_3_CIVILIAN) {
        effective_tier += 1;
      }
    }
  } else {
    // Insert new flow — only map write is here
    struct flow_metrics new_flow = {
        .bytes_in_window = packet_bytes,
        .window_id = current_window_id,
    };
    bpf_map_update_elem(&flow_state_map, &fkey, &new_flow, BPF_ANY);
  }

  // ==========================================
  // Phase 4: Token Bucket Drain & Refill Math
  // ==========================================
  __u32 tier_key = effective_tier;
  struct bucket_state *bucket =
      bpf_map_lookup_elem(&token_bucket_map, &tier_key);

  if (bucket) {
    // Guard: first packet initializes timestamp without generating tokens
    if (bucket->last_update == 0) {
      bucket->last_update = now;
    }

    __u64 delta = now - bucket->last_update;
    if (delta > MAX_REFILL_DELTA) {
      delta = MAX_REFILL_DELTA; // Clamp to prevent massive bursts after idle
    }

    // Re-scale math to avoid overflow: rate is bytes per sec.
    // delta is ns. generated = delta_ns * (rate / 1e9)
    __u64 generated_tokens =
        (delta * bucket->rate_bytes_per_sec) / 1000000000ULL;

    __s64 updated_tokens = bucket->tokens + generated_tokens;
    if (updated_tokens > (__s64)bucket->capacity) {
      updated_tokens = bucket->capacity;
    }

    // Drain tokens by packet bytes
    updated_tokens -= packet_bytes;

    bucket->tokens = updated_tokens;
    bucket->last_update = now;

    // Adaptive Shedding (RED Logic)
    if (updated_tokens < 0) {
      // Bucket empty. Fetch system load pressure
      __u32 load_key = 0;
      __u32 *load_factor_ptr = bpf_map_lookup_elem(&system_load_map, &load_key);
      __u32 load_factor = load_factor_ptr ? *load_factor_ptr : 0; // 0 to 100

      // Calculate drop probability (P_drop)
      __u32 p_drop = 100; // Default drop

      if (effective_tier == TIER_1_RESCUE) {
        // Tier 1 drops lightly, scales up slowly with load
        p_drop = load_factor / 2; // Max 50% drop rate even at 100 load
      } else if (effective_tier == TIER_2_INFRA) {
        // Tier 2 drops moderately
        p_drop = load_factor; // Scales 1:1, reaches 100% drop
      } else {
        // Tier 3 Civilian: Aggressive drop when bucket empty regardless of
        // global load (protects CPU)
        p_drop = 95 + (load_factor / 20); // 95% to 100% drop rate
      }

      if (p_drop >= 100 || (bpf_get_prandom_u32() % 100) < p_drop) {
        record_stat(1);
        return XDP_DROP;
      }
    }
  } else {
    // Failsafe drop if no bucket configuration
    record_stat(1);
    return XDP_DROP;
  }

  record_stat(0);
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
