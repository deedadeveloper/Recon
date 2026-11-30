#!/usr/bin/env bash
# Forensic Pipeline Wrapper

echo "[*] Starting recon capture..."
bash ./recon.sh "$@"

# Automatically find the latest recon_logs directory created just now
LATEST_LOG_DIR=$(ls -d recon_logs_* 2>/dev/null | tail -n 1)

if [ -z "$LATEST_LOG_DIR" ]; then
    echo "[!] Error: No log directory found."
    exit 1
fi

echo "[*] Handing off $LATEST_LOG_DIR to examiner..."
bash ./examine.sh "$LATEST_LOG_DIR"
