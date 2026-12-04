#!/usr/bin/env bash
# Run the kernel-host-checks suite against 7.3.7-natalie-pc on usiso.
# Output is tee'd to a stable log (default ~/kernel-5000-checks.log) and a
# machine-readable results.json is written next to this script.
set -uo pipefail
cd "$(dirname "$0")"
LOG="${KHC_LOG:-$HOME/kernel-5000-checks.log}"
python3 run_checks.py "$@" 2>&1 | tee "$LOG"
