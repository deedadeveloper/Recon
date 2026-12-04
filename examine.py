#!/usr/bin/env python3
"""Recon analyzer: reads a recon_logs_* directory and prints a summary.

This ANALYZES. It never captures anything and never re-runs recon.sh.

Reads: active_sockets.txt (ss output), egress_sample.log + dns_queries.log
(capture.py /proc output), local_arp.txt (ip neigh) or proc_arp.txt,
interface_counters.txt, WARNINGS.txt.

Prints: listening ports + owning processes, established external
connections, local devices from ARP, interface counters, DNS picture, and
anything unusual (flagged as heuristics, not verdicts).

Usage: examine.py [log_dir]   (default: newest recon_logs_* in cwd)
"""

import glob
import os
import re
import sys

COMMON_PORTS = {22, 53, 80, 123, 443, 465, 587, 993, 995, 5222, 5223,
                8080, 8443, 8000, 9000}

EGRESS_RE = re.compile(
    r"^(TCP|UDP)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+\[(external|private|loopback)\]"
)
DNS_SOCK_RE = re.compile(r"^UDP\s+\S+\s+(\S+)\s+->\s+(\S+)\s+uid=(\S+)")
NAMESERVER_RE = re.compile(r"^#\s+nameserver:\s+(\S+)")


def read_lines(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return None


def port_of(addr):
    """'192.168.1.5:443' or '[::1]:22' -> 443 / 22. '*' or '' -> None."""
    if not addr:
        return None
    addr = addr.strip("[]")
    if ":" not in addr:
        return None
    port = addr.rsplit(":", 1)[1]
    try:
        return int(port)
    except ValueError:
        return None


def host_of(addr):
    if not addr:
        return ""
    addr = addr.strip()
    if addr.startswith("["):
        return addr[1:addr.find("]")] if "]" in addr else addr
    return addr.rsplit(":", 1)[0] if ":" in addr else addr


def parse_ss(path):
    """Return (listening, established_external, time_wait_count)."""
    lines = read_lines(path)
    listening, established, tw = [], [], 0
    if lines is None:
        return listening, established, tw, False
    for line in lines[1:]:  # skip header
        # Real `ss -tupn` columns: netid state recv-q send-q local peer [process]
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        state, local, peer = parts[1], parts[4], parts[5]
        proc = parts[6] if len(parts) > 6 else ""
        if state == "TIME-WAIT":
            tw += 1
        if state == "LISTEN":
            listening.append((local, proc))
        elif state == "ESTAB":
            peer_host = host_of(peer)
            if peer_host and not peer_host.startswith(("127.", "10.",
                                                       "192.168.", "::1")) \
                    and not peer_host.startswith("172."):
                established.append((local, peer, proc))
            elif peer_host.startswith("172."):
                # 172.16/12 is private; other 172.x is public.
                try:
                    second = int(peer_host.split(".")[1])
                    if not 16 <= second <= 31:
                        established.append((local, peer, proc))
                except (ValueError, IndexError):
                    established.append((local, peer, proc))
    return listening, established, tw, True


def parse_egress(path):
    rows = []
    lines = read_lines(path)
    if lines is None:
        return rows, False
    stale = any("tcpdump: command not found" in l for l in lines)
    if stale:
        return rows, "stale"
    for line in lines:
        m = EGRESS_RE.match(line)
        if m:
            rows.append({"proto": m.group(1), "state": m.group(2),
                         "local": m.group(3), "remote": m.group(4),
                         "class": m.group(5)})
    return rows, True


def parse_dns(path):
    lines = read_lines(path)
    if lines is None:
        return [], [], False
    if any("tcpdump: command not found" in l for l in lines):
        return [], [], "stale"
    servers, socks = [], []
    for line in lines:
        m = NAMESERVER_RE.match(line)
        if m:
            servers.append(m.group(1))
            continue
        m = DNS_SOCK_RE.match(line)
        if m:
            socks.append((m.group(1), m.group(2)))
    return servers, socks, True


def parse_arp(log_dir):
    """Prefer `ip neigh` output, fall back to /proc/net/arp dump."""
    devices = []
    lines = read_lines(os.path.join(log_dir, "local_arp.txt"))
    if lines:
        for line in lines:
            parts = line.split()
            if len(parts) < 5:
                continue
            mac = parts[4] if parts[3] == "lladdr" else ""
            state = parts[-1] if parts else ""
            devices.append((parts[0], mac, state))
    if devices:
        return devices, True
    lines = read_lines(os.path.join(log_dir, "proc_arp.txt"))
    if lines:
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            parts = line.split()
            if len(parts) >= 2:
                devices.append((parts[0], parts[1], parts[2]
                                if len(parts) > 2 else ""))
    return devices, bool(devices)


def parse_counters(path):
    rows = []
    lines = read_lines(path)
    if lines is None:
        return rows, False
    for line in lines:
        if line.startswith("#") or not line.strip() \
                or line.startswith("iface"):
            continue
        parts = line.split()
        if len(parts) >= 9:
            rows.append((parts[0], parts[1], parts[2], parts[5], parts[6]))
    return rows, True


def newest_log_dir():
    dirs = sorted(glob.glob("recon_logs_*"),
                  key=lambda d: os.path.getmtime(d))
    return dirs[-1] if dirs else None


def section(title):
    print("\n== %s ==" % title)


def main():
    log_dir = sys.argv[1] if len(sys.argv) > 1 else newest_log_dir()
    if not log_dir or not os.path.isdir(log_dir):
        print("examine.py: ERROR: no log directory found.", file=sys.stderr)
        print("usage: examine.py [recon_logs_*]", file=sys.stderr)
        return 1
    print("Recon analysis: %s" % log_dir)

    warnings = read_lines(os.path.join(log_dir, "WARNINGS.txt"))
    if warnings:
        section("Capture warnings")
        for w in warnings:
            print("  " + w)

    listening, estab_ss, tw, ss_ok = parse_ss(
        os.path.join(log_dir, "active_sockets.txt"))
    section("Listening ports")
    if not ss_ok:
        print("  (no active_sockets.txt -- ss snapshot was skipped)")
    elif not listening:
        print("  (none observed)")
    else:
        for local, proc in listening:
            flag = "  <-- listening on ALL interfaces" \
                if host_of(local) in ("0.0.0.0", "*", "::") else ""
            print("  %-22s %s%s" % (local, proc, flag))

    egress, egress_ok = parse_egress(
        os.path.join(log_dir, "egress_sample.log"))
    section("Established external connections")
    external = [r for r in egress if r["class"] == "external"
                and r["state"] == "ESTABLISHED"]
    if egress_ok == "stale":
        print("  (stale log from the tcpdump era -- cannot analyze; "
              "re-run recon.sh to regenerate)")
    elif not external and not estab_ss:
        print("  (none observed)")
    else:
        seen = set()
        for r in external:
            key = (r["local"], r["remote"])
            if key in seen:
                continue
            seen.add(key)
            print("  %-4s %-22s -> %s" % (r["proto"], r["local"], r["remote"]))
        for local, peer, proc in estab_ss:
            key = (local, peer)
            if key in seen:
                continue
            seen.add(key)
            print("  ss   %-22s -> %s  %s" % (local, peer, proc))

    devices, arp_ok = parse_arp(log_dir)
    section("Local devices (ARP)")
    if not arp_ok:
        print("  (none observed -- empty ARP table or `ip` unavailable)")
    else:
        for ip, mac, state in devices:
            print("  %-15s %-17s %s" % (ip, mac, state))

    counters, c_ok = parse_counters(
        os.path.join(log_dir, "interface_counters.txt"))
    section("Interface counters")
    if not c_ok:
        print("  (no interface_counters.txt)")
    elif not counters:
        print("  (none observed)")
    else:
        for iface, rx_b, rx_p, tx_b, tx_p in counters:
            print("  %-8s rx %s bytes / %s pkts   tx %s bytes / %s pkts"
                  % (iface, rx_b, rx_p, tx_b, tx_p))

    servers, socks, dns_ok = parse_dns(
        os.path.join(log_dir, "dns_queries.log"))
    section("DNS picture")
    if dns_ok == "stale":
        print("  (stale log from the tcpdump era -- cannot analyze; "
              "re-run recon.sh to regenerate)")
    elif dns_ok is False:
        print("  (no dns_queries.log)")
    else:
        print("  Nameservers: %s" % (", ".join(servers) if servers
                                      else "(none found)"))
        if socks:
            for local, remote in socks:
                print("  UDP socket %s -> %s" % (local, remote))
        else:
            print("  No DNS sockets in flight at capture time.")

    section("Unusual (heuristics -- check these, don't panic)")
    notes = []
    for local, proc in listening:
        if host_of(local) in ("0.0.0.0", "*", "::"):
            notes.append("Listening on ALL interfaces: %s %s"
                         % (local, proc))
    for r in egress:
        if r["class"] == "external" and r["state"] == "ESTABLISHED":
            p = port_of(r["remote"])
            if p is not None and p not in COMMON_PORTS:
                notes.append("External connection on uncommon port: "
                             "%s -> %s" % (r["local"], r["remote"]))
    if dns_ok not in (False, "stale"):
        for _local, remote in socks:
            dns_ip = host_of(remote)
            if servers and dns_ip not in servers:
                notes.append("DNS socket to %s, not a configured "
                             "nameserver (%s)" % (dns_ip, ", ".join(servers)))
    if tw > 20:
        notes.append("%d sockets in TIME-WAIT (high churn or a scan?)"
                     % tw)
    if not notes:
        print("  Nothing flagged.")
    else:
        for n in notes:
            print("  ! " + n)

    print("\n[+] Analysis complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
