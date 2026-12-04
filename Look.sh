#!/usr/bin/env bash
# Forensic Pipeline Wrapper -- capture, then analyze the newest log dir.

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[*] Starting recon capture..."
OUT="$(bash "$SCRIPT_DIR/recon.sh" "$@")"
echo "$OUT"

# recon.sh prints LOG_DIR=<path> as its last line; fall back to newest dir.
LOG_DIR="$(echo "$OUT" | grep '^LOG_DIR=' | tail -n 1 | cut -d= -f2-)"
if [ -z "$LOG_DIR" ]; then
    LOG_DIR="$(ls -dt "$SCRIPT_DIR"/recon_logs_*/ 2>/dev/null | head -n 1)"
fi

if [ -z "$LOG_DIR" ] || [ ! -d "$LOG_DIR" ]; then
    echo "[!] Error: No log directory found."
    exit 1
fi

echo "[*] Handing off $LOG_DIR to examiner..."
bash "$SCRIPT_DIR/examine.sh" "$LOG_DIR"
