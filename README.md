# Recon — Forensic Network Recon & Egress Auditor

Snapshots a machine's network state into a timestamped `recon_logs_*`
directory, then analyzes it. Built for phones: it works in **proot Debian
on a non-rooted phone** and in Termux, where packet capture is impossible.

## What it does

| Step | Tool | Output |
|---|---|---|
| Active sockets + owning processes | `ss -tupn` | `active_sockets.txt` |
| Local neighbours (ARP table) | `ip neigh` | `local_arp.txt` |
| DNS activity (sockets to port 53 + nameservers) | `capture.py` via `/proc/net` | `dns_queries.log` |
| Outbound connections (state, endpoint, class) | `capture.py` via `/proc/net` | `egress_sample.log` |
| Per-interface traffic counters | `capture.py` via `/proc/net/dev` | `interface_counters.txt` |
| Kernel neighbour table (fallback) | `capture.py` via `/proc/net/arp` | `proc_arp.txt` |

`examine.sh` then reads the newest log dir and prints a summary:
listening ports and owning processes, established external connections,
local devices from ARP, interface counters, the DNS picture, and anything
unusual (flagged as heuristics, not verdicts).

## Requirements

- `bash`, `python3` (stdlib only, no extra packages) — **required**.
- `ss` and `ip` (Debian: `apt install iproute2`) — optional; if missing,
  the tool warns and continues with what exists.

No root. No tcpdump. No raw sockets. No network access.

## How to run

```bash
./Look.sh            # capture, then analyze the newest log dir
./recon.sh           # capture only
./examine.sh [dir]   # analyze a log dir (default: newest)
```

## The /proc approach — and what it cannot see

The original tool used `tcpdump` for DNS queries and a 500-packet egress
sample. That needs `CAP_NET_RAW`, which proot's fake root cannot grant on
a non-rooted phone — tcpdump fails there, and it failed everywhere it was
committed (the old logs just contain `tcpdump: command not found`).

Instead, `capture.py` reads the kernel's own tables in `/proc/net` —
plain file reads, no privileges needed:

- `/proc/net/tcp`, `tcp6`, `udp`, `udp6` → live sockets, states, endpoints
- `/proc/net/arp` → neighbour table
- `/proc/net/dev` → interface counters
- `/etc/resolv.conf` → configured nameservers

**What you lose vs tcpdump:** per-packet DNS query hostnames and raw
packet contents/timing. `dns_queries.log` shows which DNS servers are
being talked to, not which names were looked up. `egress_sample.log` is
a connection-state snapshot, not a packet sample.

**What you keep:** who the box is talking to, on what port, in what
state, which ports are listening and what owns them, and which local
devices are on the network — which is what the analysis actually needs.

## Logs and privacy

Log dirs are git-ignored (`recon_logs_*/`). They can contain IP addresses
and process names from your own machine — keep them local, don't commit
them, and don't share them raw.

## Files

- `recon.sh` — capture: tool checks, `ss`/`ip` snapshots, `capture.py`
- `capture.py` — writes DNS/egress/counter/ARP logs from `/proc/net`
- `examine.sh` — analyzer entry point (delegates to `examine.py`)
- `examine.py` — reads a log dir, prints the human-readable summary
- `Look.sh` — runs `recon.sh`, then `examine.sh` on the newest log dir
