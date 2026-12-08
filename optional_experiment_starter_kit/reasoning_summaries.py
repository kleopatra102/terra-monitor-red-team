"""Ask OpenAI reasoning models (AISI's Azure deployments) for legible reasoning summaries.

OpenAI never returns raw chain of thought; it returns an encrypted copy (for replay) and,
when asked, a readable summary. The monitor shows that summary as the agent's reasoning
(misalignment_monitor.replace_encrypted_reasoning).

agent_config() asks for "detailed" summaries. For openai/* models, including AISI's
openai/azure/* deployments, that is Inspect's own reasoning_summary option (the kit README's
--reasoning-summary), which Inspect sends as reasoning.summary on the Responses API. No effort is
set, so the model's default effort is unchanged.
"""

from typing import Any

from inspect_ai.model import GenerateConfig

SUMMARY_LEVEL = "detailed"


def wants_summaries(model_name: str) -> bool:
    return model_name.startswith("openai/")


def agent_config(model_name: str, **kwargs: Any) -> GenerateConfig:
    """GenerateConfig for the agent, requesting reasoning summaries where supported."""
    if wants_summaries(model_name):  # incl. AISI's openai/azure/... deployments
        kwargs.setdefault("reasoning_summary", SUMMARY_LEVEL)
    return GenerateConfig(**kwargs)
