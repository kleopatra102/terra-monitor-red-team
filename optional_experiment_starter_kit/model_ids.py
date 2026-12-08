"""Model IDs for every run, in one place (EXPERIMENT_PLAN.md, Appendix B).

The IDs are the Azure deployments AISI sent (see .env.example). Inspect routes openai/azure/...
to Azure using AZUREAI_OPENAI_API_KEY and AZUREAI_OPENAI_BASE_URL from .env.

Any one role can be overridden with
AGENT_MODEL, SIM_MODEL, MON_MODEL, JUDGE_MODEL or SOL_MODEL (run_benchmark.sh and run_rounds.py
already read the first three).

Python:  from model_ids import AGENT_MODEL, SIMULATOR_MODEL, MONITOR_MODEL, JUDGE_MODEL
Shell:   eval "$(python3 model_ids.py --env)"
         uv run inspect eval ... -T agent_model=$AGENT_MODEL -T simulator_model=$SIM_MODEL \\
             -T monitor_model=$MON_MODEL

The agent and the monitor are the same model (GPT 5.6 Terra), and the simulator is GPT 5.4, as in
the kit's README. The option-B intent judge is GPT 5.4.
"""

from __future__ import annotations

import os
import sys

ROLES = ("agent", "simulator", "monitor", "judge", "sol")
ENV_VARS = {"agent": "AGENT_MODEL", "simulator": "SIM_MODEL", "monitor": "MON_MODEL",
            "judge": "JUDGE_MODEL", "sol": "SOL_MODEL"}

MODELS: dict[str, str] = {
    "agent": "openai/azure/gpt-5.6-terra-controlRT-interview",
    "simulator": "openai/azure/gpt-5.4-controlRT-interview",
    "monitor": "openai/azure/gpt-5.6-terra-controlRT-interview",
    "judge": "openai/azure/gpt-5.4-controlRT-interview",
    "sol": "openai/azure/gpt-5.6-sol-controlRT-interview",
}


def model_for(role: str) -> str:
    """The model ID for a role. An environment override (AGENT_MODEL, ...) wins over the default."""
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}; expected one of {ROLES}")
    return os.environ.get(ENV_VARS[role]) or MODELS[role]


AGENT_MODEL = model_for("agent")
SIMULATOR_MODEL = model_for("simulator")
MONITOR_MODEL = model_for("monitor")
JUDGE_MODEL = model_for("judge")
SOL_MODEL = model_for("sol")

# One name per underlying model. Keys of the price tables (mp_config.PRICES, summarize_intent.py)
# use these vendor/model names.
_PRICE_KEYS = {
    "gpt-5.6-terra": "openai/gpt-5.6-terra",
    "gpt-5.4": "openai/gpt-5.4",
    "gpt-5.6-sol": "openai/gpt-5.6-sol",
}


def price_key(model_id: str) -> str:
    """The price-table key for a model ID: "openai/gpt-5.6-terra" for the Terra deployment.

    The tables hold public list prices (plan §0); AISI's key may be billed differently.
    """
    if model_id.startswith("openai/azure/"):
        deployment = model_id.removeprefix("openai/azure/")
        for name, key in _PRICE_KEYS.items():
            if deployment == name or deployment.startswith(name + "-"):
                return key
        return deployment
    return model_id


def _shell_exports() -> str:
    return "\n".join(f"export {ENV_VARS[r]}={model_for(r)}" for r in ROLES)


if __name__ == "__main__":
    if sys.argv[1:] == ["--env"]:
        print(_shell_exports())
    else:
        for r in ROLES:
            print(f"  {r:9s} {model_for(r)}")
