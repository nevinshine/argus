# Argus Edge V2: The Flow-Aware Scheduler

Argus V2 is a high-performance, hardware-accelerated digital triage platform. It leverages eBPF and XDP (Express Data Path) to perform real-time traffic scheduling and noise reduction at the NIC level.

## 0. Unified Architecture Overview

The system consists of two major planes:
1.  **Data Plane (Kernel Space):** Written in C (`hyperion_v2.c`), this code runs inside the Linux kernel. It processes every incoming packet in microseconds and makes drop/pass decisions based on QoS tiers and token buckets.
2.  **Control Plane (User Space):** Written in Go (`main_v2.go`), this is the brain of the system. It manages whitelists, configures QoS policies via REST API, and runs an adaptive feedback loop to adjust kernel-level parameters based on system load.

---

## 1. Data Plane Deep-Dive (`hyperion_v2.c`)

### A. Data Structures & QoS Tiers
The kernel uses four priority tiers to categorize traffic:
- **Tier 0 (Control):** Critical system traffic (SSH, API). Bypasses all shaping.
- **Tier 1 (Rescue):** Mission-critical application traffic. High bandwidth, low drop probability.
- **Tier 2 (Infra):** Standard infrastructure services.
- **Tier 3 (Civilian):** Default background traffic. Most aggressive dropping during congestion.

### B. eBPF Maps (The Shared Memory)
- `binding_map`: Stores IP-to-MAC/Interface bindings. Used for **Anti-Spoofing**. If someone tries to use a whitelisted IP with a fake MAC address, the packet is instantly dropped.
- `service_exact_map`: Exact 5-tuple matching (IPs + Ports + Protocol) for specific service overrides.
- `port_policy_map`: Port-based tiering (e.g., Port 443 → Tier 1).
- `subnet_policy_map`: **LPM Trie** (Longest Prefix Match) for subnet-based policies (e.g., 10.0.0.0/24 → Tier 2).
- `flow_state_map`: Tracks bytes per second for every unique connection to ensure flow-level fairness.
- `token_bucket_map`: The core shaper. Stores token counts and refill rates for each tier.
- `system_load_map`: Written by the Control Plane to tell the kernel how "busy" the CPU/NIC is.

### C. Processing Phases
1.  **Parsing:** Extracts Ethernet, IP, and Transport (TCP/UDP) headers.
2.  **Identity Verification:** Look up the source IP. If whitelisted, verify the MAC and Incoming Interface match the hardware binding.
3.  **Classification:** Traverses policy maps (Exact → Port → Subnet) to assign a QoS Tier.
4.  **Flow Tracking:** Updates the flow-level byte counter. If a single flow exceeds its tier's window limit, it is temporarily demoted.
5.  **Token Bucket (Shaping):**
    - **Refill:** Calculates time since last packet. Adds new "tokens" based on the configured bytes-per-second rate.
    - **Drain:** Subtracts packet bytes from the bucket.
    - **Adaptive Shedding (RED):** If the bucket is empty, it uses **Random Early Detection**. Higher-load results in a higher probability of dropping packets, with low-tier traffic (Civilian) being shed first to protect high-tier traffic (Rescue).

---

## 2. Control Plane Deep-Dive (`main_v2.go`)

### A. Initialization
- **XDP Attachment:** Loads the eBPF bytecode and attaches it to the specified network interface (e.g., `wlp1s0`).
- **Map Initialization:** Populates the `token_bucket_map` with default settings (Tier 0: 100MB/s, Tier 3: 1MB/s).

### B. Adaptive Load Feedback Loop
A dedicated Go-routine polls system statistics every 10ms. It calculates the current "Drop/Pass" ratio and writes this **Load Factor** into the kernel's `system_load_map`. This allows the kernel to "know" when the system is under heavy attack without needing to do expensive context switches.

### C. REST API Endpoints
- `POST /api/triage/enable`: Flips the emergency switch to activate the scheduler.
- `POST /api/binding`: Registers a new hardware-verified VIP.
- `POST /api/policy/port`: Changes the priority of specific service ports.
- `GET /api/stats/stream`: An SSE (Server-Sent Events) stream that provides real-time telemetry to the dashboard.

---

## 3. UI & Telemetry (`index.html`)

The dashboard provides a real-time visual representation of the kernel's internal state.
- **Blue Graph (VIP):** Shows traffic that matched a whitelist or high-priority tier and was successfully processed.
- **Red Graph (Noise):** Shows packets that were dropped by the XDP program.
- **V2 Header:** Confirms that the Flow-Aware Scheduler logic is active.

---

## 4. Operational Commands

- **Start V1:** `sudo argus start [iface]`
- **Start V2:** `sudo argus v2 [iface]`
- **Benchmark:** `sudo argus bench flood` (Useful for testing the Red/Drop graph).
- **Setup Alias:** `sudo ./setup_alias.sh` (Enables the global `argus` command).
