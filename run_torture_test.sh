#!/bin/bash
# ==============================================================================
# ARGUS EDGE: THE ULTIMATE TORTURE TEST
# Multi-Vector Congestion Simulation & Hardware Offload Verification
# ==============================================================================

TARGET_IP=${1:-127.0.0.1}
TARGET_PORT=${2:-8443}
DURATION=${3:-30}

echo "=========================================================================="
echo " 🔥 ARGUS EDGE: INITIATING MAXIMUM TORTURE TEST 🔥"
echo "=========================================================================="
echo "Target IP:      $TARGET_IP"
echo "Target Port:    $TARGET_PORT"
echo "Duration:       ${DURATION} seconds"
echo "Vectors:        UDP Flood, TCP SYN Flood, Parallel ICMP Storm"
echo "Expected State: XDP filters millions of packets; CPU remains <10%; API is responsive."
echo "--------------------------------------------------------------------------"

if [ "$EUID" -ne 0 ]; then
    echo "[!] CRITICAL: This torture test requires root privileges (sudo)."
    exit 1
fi

if ! command -v hping3 &> /dev/null; then
    echo "[!] hping3 is required. Please install it (e.g., sudo dnf install hping3)."
    exit 1
fi

echo "[*] Launching Traffic Surge Vector 1: UDP Flood (Bypassing SYN Cookies)..."
hping3 --udp --flood -p $TARGET_PORT $TARGET_IP > /dev/null 2>&1 &
UDP_PID=$!

echo "[*] Launching Traffic Surge Vector 2: TCP SYN Flood (Connection Exhaustion)..."
hping3 -S --flood -p $TARGET_PORT $TARGET_IP > /dev/null 2>&1 &
SYN_PID=$!

echo "[*] Launching Traffic Surge Vector 3: Parallel ICMP Storm (Fragmentation/Interrupts)..."
for i in {1..20}; do
    ping -i 0.001 -W 1 $TARGET_IP > /dev/null 2>&1 &
    PING_PIDS+=($!)
done

echo "--------------------------------------------------------------------------"
echo "[!] ALL CONGESTION VECTORS ACTIVE. SYSTEM UNDER EXTREME LOAD."
echo "--------------------------------------------------------------------------"

echo "[*] Tracking CPU Kernel Load (via vmstat)..."
vmstat 1 3

echo "--------------------------------------------------------------------------"
echo "[*] Testing Control Plane API Latency Under Fire..."
for i in {1..3}; do
    LATENCY=$(curl -k -s -w "%{time_total}\n" -o /dev/null https://127.0.0.1:8443/ || echo "FAILED")
    echo "API Response Time (Poll $i): ${LATENCY}s"
    sleep 1
done

echo "--------------------------------------------------------------------------"
echo "[*] Sustaining traffic surge for remaining duration..."
sleep $((DURATION - 6))

echo "=========================================================================="
echo "[*] CEASING FIRE. Terminating all surge vectors..."
kill -9 $UDP_PID $SYN_PID 2>/dev/null
for pid in "${PING_PIDS[@]}"; do
    kill -9 $pid 2>/dev/null
done
killall ping 2>/dev/null

echo "=========================================================================="
echo " TEST COMPLETE. Verify the XDP Drop telemetry on the Argus Dashboard!"
echo "=========================================================================="
