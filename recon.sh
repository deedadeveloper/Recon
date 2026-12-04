#!/usr/bin/env bash
# Forensic Network Recon & Egress Auditor -- connection-state edition.
#
# Snapshots the box's network state and writes it into a timestamped
# recon_logs_* directory. NO packet capture: no tcpdump, no raw sockets,
# no root required. Connection data comes from `ss`, `ip neigh`, and
# capture.py reading /proc/net directly, so this works in proot Debian on
# a non-rooted phone as well as in Termux and on plain Linux.
#
# Usage: ./recon.sh
# Prints LOG_DIR=<path> as its last line (Look.sh parses it).

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_DIR="./recon_logs_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$LOG_DIR"

echo "[*] Initializing forensic network recon (connection-state, no capture)"
echo "[*] Data destination: $LOG_DIR"

# --- Tool checks -----------------------------------------------------------
# python3 is required: capture.py is the only source of the DNS/egress logs.
if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] ERROR: python3 is required but not found."
    echo "[!] Install python3 (Debian: apt install python3) and re-run."
    exit 1
fi

HAVE_SS=0
HAVE_IP=0
command -v ss >/dev/null 2>&1 && HAVE_SS=1
command -v ip >/dev/null 2>&1 && HAVE_IP=1

warn() {
    echo "[!] WARNING: $*"
    echo "[!] WARNING: $*" >> "$LOG_DIR/WARNINGS.txt"
}

# --- 1. Snapshot active TCP/UDP sockets and owning processes --------------
if [ "$HAVE_SS" -eq 1 ]; then
    echo "[*] Dumping active network connections & listening ports..."
    ss -tupn > "$LOG_DIR/active_sockets.txt" 2>/dev/null
    # Header line only == nothing observed; say so instead of pretending.
    if [ "$(tail -n +2 "$LOG_DIR/active_sockets.txt" | grep -c .)" -eq 0 ]; then
        warn "ss returned no sockets (empty snapshot in active_sockets.txt)."
    fi
else
    warn "ss not found -- active_sockets.txt skipped. (Debian: apt install iproute2)"
fi

# --- 2. Dump current ARP table to map local physical devices --------------
if [ "$HAVE_IP" -eq 1 ]; then
    echo "[*] Mapping local network neighbors (ARP table)..."
    ip neigh > "$LOG_DIR/local_arp.txt" 2>/dev/null
    if [ "$(grep -c . "$LOG_DIR/local_arp.txt")" -eq 0 ]; then
        warn "ip neigh returned no neighbours (empty local_arp.txt). See proc_arp.txt for the kernel table."
    fi
else
    warn "ip not found -- local_arp.txt skipped. See proc_arp.txt for the kernel table. (Debian: apt install iproute2)"
fi

# --- 3. Connection-state logs from /proc/net (replaces tcpdump) ------------
echo "[*] Writing DNS + egress logs from /proc/net (no packet capture)..."
python3 "$SCRIPT_DIR/capture.py" "$LOG_DIR" || {
    echo "[!] ERROR: capture.py failed. Logs are incomplete."
    exit 1
}

echo "[+] Recon complete. Review files inside: $LOG_DIR"
echo "LOG_DIR=$LOG_DIR"
