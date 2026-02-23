#!/bin/bash
# ==============================================================================
# ARGUS EDGE: Alias Setup
# Configures the 'argus' command for global shell access.
# ==============================================================================

ARGUS_DIR="/home/nevinshine/code/argus"
CLI_PATH="$ARGUS_DIR/argus_cli.sh"
DEST_PATH="/usr/local/bin/argus"

echo "[*] Setting up 'argus' CLI alias..."

if [ ! -f "$CLI_PATH" ]; then
    echo "[!] Error: argus_cli.sh not found at $CLI_PATH"
    exit 1
fi

# Ensure the script is executable
chmod +x "$CLI_PATH"

# Create symlink in /usr/local/bin
echo "[*] Creating symlink at $DEST_PATH (requires sudo)..."
sudo ln -sf "$CLI_PATH" "$DEST_PATH"

if [ $? -eq 0 ]; then
    echo "[+] Success! You can now run the CLI using the 'argus' command."
    echo "    Example: sudo argus start lo"
    echo "    Example: sudo argus v2 lo"
else
    echo "[!] Failed to create symlink. Try running with sudo if permissions are denied."
    exit 1
fi
