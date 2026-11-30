#!/usr/bin/env bash
# Forensic Network Recon & Egress Auditor
# Run with root/sudo privileges for full interface visibility.

INTERFACE="${1:-any}"
LOG_DIR="./recon_logs_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$LOG_DIR"

echo "[*] Initializing forensic network recon on interface: $INTERFACE"
echo "[*] Data destination: $LOG_DIR"

# 1. Snapshot active TCP/UDP sockets and owning processes
echo "[*] Dumping active network connections & listening ports..."
ss -tupn > "$LOG_DIR/active_sockets.txt"

# 2. Dump current ARP table to map local physical devices
echo "[*] Mapping local network neighbors (ARP table)..."
ip neigh > "$LOG_DIR/local_arp.txt"

# 3. Capture live DNS queries (Port 53) in background
echo "[*] Sniffing DNS queries to map external domain lookups..."
tcpdump -i "$INTERFACE" -nn -q "port 53" > "$LOG_DIR/dns_queries.log" 2>&1 &
TCPDUMP_PID=$!

# 4. Capture a sample of non-local egress packets (IP destinations)
echo "[*] Capturing sample egress traffic (500 packets)..."
tcpdump -i "$INTERFACE" -nn -c 500 "not broadcast and not multicast and not arp" > "$LOG_DIR/egress_sample.log" 2>&1

# Cleanup background capture
kill $TCPDUMP_PID 2>/dev/null
echo "[+] Recon complete. Review files inside: $LOG_DIR"
