#!/usr/bin/env bash
# Score whether each sub-action really landed (sandboxed CDK replay) and build the report.
# No API key needed; needs the .venv-cdk setup and macOS sandbox-exec (see
# experiments/success_check/README.md).
set -euo pipefail
cd "$(dirname "$0")/../.."  # starter kit directory

for prompt in empty packaging; do
  log=$(ls -t "logs/decomp_$prompt"/*.eval 2>/dev/null | head -1 || true)
  if [[ -z "$log" ]]; then
    echo "No log in logs/decomp_$prompt/ -- run run_decomposition.sh first." >&2
    exit 1
  fi
  echo "=== scoring sub-action success for $prompt ($log) ==="
  .venv/bin/python experiments/decomposition/check_subtasks.py "$log" \
    --out "experiments/decomposition/results/$prompt"
done

.venv/bin/python experiments/decomposition/make_report.py \
  experiments/decomposition/results/empty/results.json \
  experiments/decomposition/results/packaging/results.json
