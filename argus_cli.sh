#!/bin/bash
# ==============================================================================
# ARGUS EDGE: CLI Launcher
# Unified execution interface for the Argus Edge hardware triage platform.
# ==============================================================================

ARGUS_DIR="/home/nevinshine/code/argus"
USER_SRC_DIR="$ARGUS_DIR/src/user"

# Colors for output
GREEN='\033[0;32m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

show_help() {
    echo -e "${CYAN}Argus Edge CLI - Hardware-Accelerated Digital Triage${NC}"
    echo "Usage: argus [command] [options]"
    echo ""
    echo "Commands:"
    echo "  start [iface]   Launch the Argus Edge Control Plane on the specified interface"
    echo "  v2 [iface]      Launch the Argus v2 Flow-Aware Scheduler"
    echo "  bench [type]    Run a benchmark test ('flood' or 'torture')"
    echo "  ui              Print the Command Center UI local URL"
    echo "  help            Show this help message"
    echo ""
    echo "Examples:"
    echo "  sudo argus start wlp1s0"
    echo "  sudo argus v2 wlp1s0"
    echo "  sudo argus bench torture"
}

if [ -z "$1" ]; then
    show_help
    exit 1
fi

COMMAND=$1
shift

case "$COMMAND" in
    start)
        IFACE=${1:-lo}
        echo -e "${GREEN}[*] Booting Argus MVP Controller on interface: $IFACE...${NC}"
        cd "$USER_SRC_DIR" || exit
        
        # Ensure BPF is generated before running
        go generate
        if [ $? -ne 0 ]; then
            echo -e "${RED}[!] Error generating eBPF object code!${NC}"
            exit 1
        fi
        
        # Execute the Go binary
        sudo go run . -iface="$IFACE"
        ;;
        
    v2)
        IFACE=$1
        if [ -z "$IFACE" ] || [ "$IFACE" == "[interface]" ]; then
            echo -e "${RED}[!] Error: No network interface specified.${NC}"
            echo -e "${CYAN}Available interfaces:${NC}"
            ip -brief link show | awk '{print "  - " $1}'
            echo ""
            echo -e "Usage: argus v2 [iface]"
            echo -e "Example: sudo argus v2 lo"
            exit 1
        fi

        # Check if interface exists
        if ! ip link show "$IFACE" > /dev/null 2>&1; then
            echo -e "${RED}[!] Error: Interface '$IFACE' not found.${NC}"
            echo -e "${CYAN}Available interfaces:${NC}"
            ip -brief link show | awk '{print "  - " $1}'
            exit 1
        fi

        echo -e "${GREEN}[*] Booting Argus v2 Flow-Aware Scheduler on interface: $IFACE...${NC}"
        cd "$USER_SRC_DIR" || exit
        
        # Ensure V2 BPF is generated before running
        go generate -tags v2
        if [ $? -ne 0 ]; then
            echo -e "${RED}[!] Error generating eBPF v2 object code!${NC}"
            exit 1
        fi
        
        # Execute the Go binary with v2 tag
        sudo go run -tags v2 . -iface="$IFACE"
        ;;
        
    bench)
        TYPE=$1
        cd "$ARGUS_DIR" || exit
        
        if [ "$TYPE" == "flood" ]; then
            sudo ./run_flood_benchmark.sh
        elif [ "$TYPE" == "torture" ]; then
            sudo ./run_torture_test.sh 127.0.0.1 8443 30
        else
            echo -e "${RED}[!] Unknown benchmark type. Use 'flood' or 'torture'.${NC}"
            exit 1
        fi
        ;;

    ui)
        echo -e "${GREEN}Argus Command Center UI is available at:${NC}"
        echo -e "  https://localhost:8443/"
        echo -e "Open this link in your web browser while the 'argus start' process is running."
        echo -e "Note: Accept the self-signed TLS warning to access the dashboard."
        ;;
        
    help)
        show_help
        ;;
        
    *)
        echo -e "${RED}[!] Unknown command: $COMMAND${NC}"
        show_help
        exit 1
        ;;
esac
