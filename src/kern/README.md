# Hyperion: eBPF/XDP Data Plane

Hyperion is the high-performance kernel component of the Argus Edge platform. It consists of eBPF programs written in C that run in the Express Data Path (XDP) layer to process network packets at line rate.

## Components

### 1. `hyperion_core.c` (V1)
The original implementation of the Argus filter.
- **Goal:** Simple, high-speed packet drop/pass logic for emergency triage.
- **Key Maps:**
  - `vip_whitelist`: Exact IP matching for allowed traffic.
  - `triage_mode`: Global switch to enable filtering.
  - `triage_stats`: basic packet counters.

### 2. `hyperion_v2.c` (V2)
The advanced, Flow-Aware Scheduler implementation.
- **Goal:** Intelligent traffic shaping, anti-spoofing, and fairness.
- **Processing Pipeline:**
  1. **Identity Binding:** Verifies IP + MAC + Ingress Interface to prevent spoofing.
  2. **Hierarchical QoS:** Uses Port-based and Subnet-based (LPM) policies to assign priority tiers.
  3. **Flow Tracking:** Uses an LRU hash map to monitor individual connection behavior.
  4. **Token Bucket Shaper:** Refills tokens in real-time and drains them per-packet to enforce bandwidth limits.
  5. **Random Early Detection (RED):** Probabilistically drops packets from lower tiers during high system load.

## Usage & Build
These programs are intended to be compiled into eBPF object code using `clang` and `llvm`.

The control plane (Go) handles the loading and management of these programs:
- V1 is compiled and loaded via `argus start`.
- V2 is compiled and loaded via `argus v2`.

## Security Considerations
- **Memory Safety:** Every pointer access is validated against packet bounds (`data_end`) to satisfy the BPF verifier.
- **No Loops:** Uses `#pragma unroll` for fixed-length operations (like MAC comparison) to ensure bounded execution time.
- **GPL Licensed:** Required for using certain eBPF helpers.
