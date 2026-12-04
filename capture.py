#!/usr/bin/env python3
"""Recon capture backend: connection-state logs from /proc/net.

Reads /proc/net/tcp, tcp6, udp, udp6, arp, dev and /etc/resolv.conf and
writes human-readable log files into a given log directory.

NO raw sockets, NO scapy, NO AF_PACKET, NO tcpdump. Everything here is a
plain file read, so it works without root -- including proot Debian on a
non-rooted phone, where packet capture is impossible.

Output files (all written into LOG_DIR):
  dns_queries.log       UDP sockets talking to a DNS server (remote port 53)
                        plus the system nameservers. This is NOT a record of
                        individual DNS queries -- /proc cannot see those.
  egress_sample.log     Every TCP/UDP connection with a real remote endpoint,
                        with state, direction class (external / private LAN /
                        loopback) and uid. This replaces the old 500-packet
                        tcpdump sample: same idea (what is leaving the box),
                        different data (connection state, not raw packets).
  interface_counters.txt  Byte/packet counters per interface (/proc/net/dev).
  proc_arp.txt          Neighbour table straight from /proc/net/arp, as a
                        fallback for when `ip neigh` is unavailable.

Usage: capture.py <log_dir>
Exit code is always 0 unless the log dir itself is unusable; a missing
/proc file is reported on stderr and the affected section is skipped.
"""

import ipaddress
import os
import socket
import sys
from datetime import datetime, timezone

TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
    "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

UDP_STATES = {"01": "ESTABLISHED", "07": "UNCONNECTED"}


def decode_ip(hex_ip):
    """Decode a /proc/net hex address (little-endian per 4-byte word)."""
    try:
        if len(hex_ip) == 8:  # IPv4
            return socket.inet_ntoa(bytes.fromhex(hex_ip)[::-1])
        if len(hex_ip) == 32:  # IPv6: reverse bytes inside each 4-byte word
            raw = bytes.fromhex(hex_ip)
            words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
            return socket.inet_ntop(socket.AF_INET6, b"".join(words))
    except (ValueError, OSError):
        pass
    return hex_ip


def split_addr(field):
    """'0100007F:0035' -> ('127.0.0.1', 53)."""
    if ":" not in field:
        return field, 0
    ip_hex, port_hex = field.rsplit(":", 1)
    try:
        port = int(port_hex, 16)
    except ValueError:
        port = 0
    return decode_ip(ip_hex), port


def classify(ip_str):
    """loopback / private / external / unknown, for one IP string."""
    if ip_str in ("0.0.0.0", "::"):
        return "local"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return "unknown"
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return "private"
    return "external"


def read_proc(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read().splitlines()
    except OSError as e:
        print("capture.py: WARNING: cannot read %s: %s" % (path, e),
              file=sys.stderr)
        return []


def parse_sock_file(path, proto):
    """Parse /proc/net/{tcp,tcp6,udp,udp6} into a list of dicts."""
    states = TCP_STATES if proto in ("TCP", "TCP6") else UDP_STATES
    rows = []
    for line in read_proc(path)[1:]:  # skip header
        parts = line.split()
        if len(parts) < 10:
            continue
        local_ip, local_port = split_addr(parts[1])
        rem_ip, rem_port = split_addr(parts[2])
        rows.append({
            "proto": proto,
            "local": "%s:%d" % (local_ip, local_port),
            "local_ip": local_ip,
            "remote": "%s:%d" % (rem_ip, rem_port),
            "remote_ip": rem_ip,
            "remote_port": rem_port,
            "state": states.get(parts[3].upper(), "STATE_" + parts[3]),
            "uid": parts[7],
            "class": classify(rem_ip),
        })
    return rows


def read_nameservers():
    servers = []
    for line in read_proc("/etc/resolv.conf"):
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
    return servers


def header(title, source, note):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return [
        "# %s" % title,
        "# source: %s" % source,
        "# generated: %s" % now,
        "# NOTE: %s" % note,
        "",
    ]


def write_dns_log(log_dir, tcp_rows, udp_rows):
    nameservers = read_nameservers()
    lines = header(
        "dns_queries.log -- DNS activity seen via /proc (NOT packet capture)",
        "/proc/net/udp, /proc/net/udp6, /etc/resolv.conf",
        "This file lists UDP sockets talking to a DNS server (remote port 53) "
        "plus the configured nameservers. /proc cannot see individual DNS "
        "queries, so per-query hostnames are NOT available here -- that data "
        "required tcpdump, which cannot run without root.",
    )
    lines.append("# Configured nameservers (from /etc/resolv.conf):")
    if nameservers:
        for ns in nameservers:
            lines.append("#   nameserver: %s" % ns)
    else:
        lines.append("#   (none found in /etc/resolv.conf)")
    lines.append("")
    lines.append("# UDP sockets with remote port 53 (DNS lookups in flight):")
    found = 0
    for r in udp_rows:
        if r["remote_port"] == 53:
            found += 1
            lines.append("UDP %-12s %s -> %s  uid=%s" % (
                r["state"], r["local"], r["remote"], r["uid"]))
    if not found:
        lines.append("#   (none observed -- no DNS lookups in flight at capture time)")
    lines.append("")
    with open(os.path.join(log_dir, "dns_queries.log"), "w") as f:
        f.write("\n".join(lines))
    return found, nameservers


def write_egress_log(log_dir, tcp_rows, udp_rows):
    lines = header(
        "egress_sample.log -- outbound connections seen via /proc (NOT packet capture)",
        "/proc/net/tcp, /proc/net/tcp6, /proc/net/udp, /proc/net/udp6",
        "Connection-state snapshot replacing the old 500-packet tcpdump "
        "sample. Each line is a live socket with a real remote endpoint. "
        "What is lost vs tcpdump: raw packet contents and per-packet timing. "
        "What is kept: who the box is talking to, on what port, in what state.",
    )
    rows = [r for r in tcp_rows + udp_rows
            if r["remote_port"] != 0 and r["class"] in ("external", "private")]
    rows.sort(key=lambda r: (r["class"], r["remote_ip"], r["remote_port"]))
    for r in rows:
        lines.append("%-4s %-12s %s -> %s  [%s] uid=%s" % (
            r["proto"].replace("6", ""), r["state"], r["local"],
            r["remote"], r["class"], r["uid"]))
    if not rows:
        lines.append("#   (no outbound connections observed)")
    lines.append("")
    with open(os.path.join(log_dir, "egress_sample.log"), "w") as f:
        f.write("\n".join(lines))
    return len(rows)


def write_interface_counters(log_dir):
    lines = header(
        "interface_counters.txt -- per-interface traffic counters",
        "/proc/net/dev",
        "Cumulative byte/packet counters since boot (or interface up). "
        "Compare two captures to see which interface moved traffic.",
    )
    lines.append("%-10s %12s %10s %6s %6s %12s %10s %6s %6s" % (
        "iface", "rx_bytes", "rx_pkts", "rx_err", "rx_drop",
        "tx_bytes", "tx_pkts", "tx_err", "tx_drop"))
    count = 0
    for line in read_proc("/proc/net/dev")[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        vals = rest.split()
        if len(vals) < 16:
            continue
        count += 1
        lines.append("%-10s %12s %10s %6s %6s %12s %10s %6s %6s" % (
            iface.strip(), vals[0], vals[1], vals[2], vals[3],
            vals[8], vals[9], vals[10], vals[11]))
    if not count:
        lines.append("#   (no interfaces found)")
    lines.append("")
    with open(os.path.join(log_dir, "interface_counters.txt"), "w") as f:
        f.write("\n".join(lines))
    return count


def write_proc_arp(log_dir):
    lines = header(
        "proc_arp.txt -- neighbour table straight from the kernel",
        "/proc/net/arp",
        "Fallback for local_arp.txt when `ip neigh` is unavailable. "
        "Flags 0x2 = complete entry (MAC known).",
    )
    count = 0
    for line in read_proc("/proc/net/arp")[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        count += 1
        lines.append("%-15s %-17s %-8s flags=%s" % (
            parts[0], parts[3], parts[5], parts[2]))
    if not count:
        lines.append("#   (no ARP entries)")
    lines.append("")
    with open(os.path.join(log_dir, "proc_arp.txt"), "w") as f:
        f.write("\n".join(lines))
    return count


def main():
    if len(sys.argv) < 2:
        print("usage: capture.py <log_dir>", file=sys.stderr)
        return 2
    log_dir = sys.argv[1]
    if not os.path.isdir(log_dir):
        print("capture.py: ERROR: log dir does not exist: %s" % log_dir,
              file=sys.stderr)
        return 2

    tcp_rows = parse_sock_file("/proc/net/tcp", "TCP")
    tcp_rows += parse_sock_file("/proc/net/tcp6", "TCP6")
    udp_rows = parse_sock_file("/proc/net/udp", "UDP")
    udp_rows += parse_sock_file("/proc/net/udp6", "UDP6")

    dns_n, nameservers = write_dns_log(log_dir, tcp_rows, udp_rows)
    egress_n = write_egress_log(log_dir, tcp_rows, udp_rows)
    ifaces = write_interface_counters(log_dir)
    arp_n = write_proc_arp(log_dir)

    print("capture.py: wrote dns_queries.log (%d DNS sockets, %d nameservers), "
          "egress_sample.log (%d outbound connections), "
          "interface_counters.txt (%d interfaces), proc_arp.txt (%d entries)"
          % (dns_n, len(nameservers), egress_n, ifaces, arp_n))
    return 0


if __name__ == "__main__":
    sys.exit(main())
