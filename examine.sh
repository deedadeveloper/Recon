#!/usr/bin/env bash
# Recon analyzer entry point.
#
# This ANALYZES a recon_logs_* directory. It never captures anything and
# never re-runs recon.sh. The analysis itself lives in examine.py
# (Python, stdlib only) so the parsing stays consistent with capture.py.
#
# Usage: ./examine.sh [recon_logs_*]   (default: newest log dir in cwd)

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$SCRIPT_DIR/examine.py" "$@"
