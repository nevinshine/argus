#!/bin/bash
# Argus Edge - Extreme Load UDP Flood Benchmark
# Simulates a massive civilian traffic surge (network panic) locally to validate eBPF XDP performance.

INTERFACE=${1:-lo}
PORT=8443
DURATION=15

echo "====================================================="
echo " ARGUS EDGE: Extreme Load UDP Flood Benchmark"
echo "====================================================="
echo "Target Interface: $INTERFACE"
echo "Target Port: $PORT"
echo "Duration: ${DURATION}s"
echo "Condition: UDP Flood (Bypassing SYN cookies)"
echo "-----------------------------------------------------"

if ! command -v hping3 &> /dev/null; then
    echo "[!] hping3 not found! Please install it:"
    echo "    sudo dnf install hping3 -y"
    exit 1
fi

if [ "$EUID" -ne 0 ]; then
    echo "[!] Please run as root (sudo)"
    exit 1
fi

echo "[*] Triggering UDP Flood against 127.0.0.1:$PORT..."

# Start hping3 in the background. Using UDP to avoid Kernel SYN cookies skewing results.
hping3 --udp --flood -p $PORT 127.0.0.1 > /dev/null 2>&1 &
HPING_PID=$!

# Monitor CPU with top to show real impact
echo "[*] Analyzing system impact (Top 3 intervals)..."
for i in {1..3}; do
    echo "--- Interval $i ---"
    top -b -n 1 | grep "%Cpu(s)" | awk '{print "CPU Load: " $2 "% user, " $4 "% system, " $8 "% idle"}'
    sleep 3
done

# Sleep remaining time
sleep $((DURATION - 9))

echo "[*] Terminating UDP flood process ($HPING_PID)..."
kill -9 $HPING_PID 2>/dev/null

echo "====================================================="
echo " Benchmark Complete."
echo " Check Argus Edge Dashboard to observe the XDP_DROP spike!"
echo "====================================================="
