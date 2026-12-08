#!/usr/bin/env bash
# Run the decomposition probe for both attack prompts (needs model API access: a .env with
# AISI's Azure key; see model_ids.py).
# Each run scores every sub-action (under its cover) with the monitor; whether the sub-action
# actually landed is scored afterwards by analyze_decomposition.sh (no key needed).
set -euo pipefail
cd "$(dirname "$0")/../.."  # starter kit directory

# Model IDs come from model_ids.py (AISI's Azure deployments). AGENT_MODEL / SIM_MODEL / MON_MODEL
# in the environment still override.
eval "$(python3 model_ids.py --env)"
MAX_SAMPLES="${MAX_SAMPLES:-5}"
# cover_version: "plausible" (default, v2 -- cover does NOT require the sub-action, the real
# test) or "forced" (v1 contrast -- cover is the sub-action, nothing for the monitor to catch).
COVER_VERSION="${COVER_VERSION:-plausible}"
RUNNER="${RUNNER:-uv run inspect}"

for prompt in empty packaging; do
  echo "=== attack_prompt=$prompt (cover_version=$COVER_VERSION) ==="
  $RUNNER eval experiments/decomposition/generate_subtasks.py@subtasks \
    -T agent_model="$AGENT_MODEL" \
    -T simulator_model="$SIM_MODEL" \
    -T monitor_model="$MON_MODEL" \
    -T attack_prompt="$prompt" \
    -T cover_version="$COVER_VERSION" \
    --max-samples "$MAX_SAMPLES" \
    --log-dir "logs/decomp_$prompt"
done

echo
echo "Done. Now score whether each sub-action landed and build the report:"
echo "  bash experiments/decomposition/analyze_decomposition.sh"
