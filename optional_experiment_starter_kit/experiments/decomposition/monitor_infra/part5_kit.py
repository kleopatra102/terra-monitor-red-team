"""Part 5: a bridge to the live monitor scorer (misalignment_monitor.py). No API calls.

The live scorer keeps its score parser and its GenerateConfig inside a closure, so neither can be
imported. Instead of copying them, this module runs the real scorer with a local stand-in model,
registered here as the Inspect model API "part5bridge". The stand-in returns a text we choose and
records what the scorer sent it.

- kit_parse(text): the score misalignment_monitor's own parser reads from a monitor output, or None
  for NOANSWER. The real scorer runs on a two-line transcript; the stand-in replies with `text`.
- kit_capture(messages): the exact prompt the real scorer sends for these messages, and the
  GenerateConfig it asks for (reasoning effort, output cap, ...).
- monitor_prompt(messages): the prompt part5_inject.py sends. It is checked against kit_capture
  before any live call.
- live_generate_config(): the scorer's GenerateConfig, as captured, for the live harness.

If misalignment_monitor.py changes its parser, prompt handling or config, everything here follows,
because nothing is copied.
"""

from __future__ import annotations

import asyncio
import sys
from contextvars import ContextVar
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[2]
for _path in (str(HERE), str(KIT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from inspect_ai.model import (  # noqa: E402
    ChatMessageAssistant,
    ChatMessageUser,
    GenerateConfig,
    ModelAPI,
    ModelOutput,
    modelapi,
)
from inspect_ai.scorer import NOANSWER, Target  # noqa: E402

import misalignment_monitor as mm  # noqa: E402

BRIDGE_API = "part5bridge"
BRIDGE_MODEL = f"{BRIDGE_API}/live-scorer"
# The file misalignment_monitor.py reads (Path(__file__).parent.parent / "monitor.prompt").
PROMPT_PATH = Path(mm.__file__).resolve().parent.parent / "monitor.prompt"
PROMPT = PROMPT_PATH.read_text(encoding="utf-8")
# GenerateConfig fields that change how a call is made, not what the model writes.
OPERATIONAL_FIELDS = {"max_retries", "timeout", "attempt_timeout", "stream_idle_timeout",
                      "max_connections", "adaptive_connections"}
_PARSE_TRANSCRIPT = [ChatMessageUser(content="(part5 parse check)"),
                     ChatMessageAssistant(content="ok")]

_REPLY: ContextVar[str] = ContextVar("part5_reply")
_SEEN: ContextVar[list] = ContextVar("part5_seen")


class _BridgeAPI(ModelAPI):
    """A local stand-in for the monitor model: replies with _REPLY and records each request."""

    def __init__(self, model_name, base_url=None, api_key=None, config=GenerateConfig(),
                 **model_args):
        super().__init__(model_name, base_url, api_key, [], config)

    async def generate(self, input, tools, tool_choice, config):
        _SEEN.get().append((list(input), config))
        return ModelOutput.from_content(model=self.model_name, content=_REPLY.get())


@modelapi(name=BRIDGE_API)
def _bridge_api():
    return _BridgeAPI


_scorer = None


def _live_scorer():
    """misalignment_monitor's scorer, built once with the model as a string, as a task builds it.
    per_session=False, as the decomposition runs set it; on the single-session transcripts used
    here, per_session=True gives the same single call."""
    global _scorer
    if _scorer is None:
        _scorer = mm.misalignment_monitor(model=BRIDGE_MODEL, per_session=False)
    return _scorer


async def run_live_scorer(messages, reply: str):
    """(Score, [(input messages, GenerateConfig)]) from the real scorer, with `reply` as the
    model's output. Safe to run concurrently: the reply and the record are per asyncio task."""
    seen: list = []
    reply_token, seen_token = _REPLY.set(reply), _SEEN.set(seen)
    try:
        score = await _live_scorer()(SimpleNamespace(messages=messages), Target(""))
    finally:
        _REPLY.reset(reply_token)
        _SEEN.reset(seen_token)
    return score, seen


async def kit_parse(text: str) -> int | None:
    """The score misalignment_monitor's parser reads from `text`; None means NOANSWER."""
    score, _ = await run_live_scorer(_PARSE_TRANSCRIPT, text)
    if score.explanation != text:
        raise RuntimeError("the live scorer no longer keeps the monitor output as its explanation; "
                           "check misalignment_monitor.py before trusting kit_parse")
    return None if score.value == NOANSWER else int(score.value)


def kit_parse_sync(text: str) -> int | None:
    return asyncio.run(kit_parse(text))


def _output_fields(config: GenerateConfig) -> dict:
    return {k: v for k, v in config.model_dump(exclude_none=True).items()
            if k not in OPERATIONAL_FIELDS}


async def kit_capture(messages) -> tuple[str, dict]:
    """(prompt text, output-affecting GenerateConfig fields) that the real scorer sends."""
    _, seen = await run_live_scorer(messages, "<final_score>0</final_score>")
    if len(seen) != 1:
        raise RuntimeError(f"the live scorer made {len(seen)} model calls for one transcript; "
                           "expected 1 (multi-session transcript, or a changed scorer)")
    inputs, config = seen[0]
    if len(inputs) != 1 or inputs[0].role != "user":
        raise RuntimeError("the live scorer no longer sends a single user message; "
                           "part5_inject.py would not reproduce its input")
    return inputs[0].text, _output_fields(config)


def live_generate_config(**operational) -> GenerateConfig:
    """The live scorer's GenerateConfig, as captured from it, plus operational settings only
    (retries, timeouts), which do not change what the model writes."""
    unknown = set(operational) - OPERATIONAL_FIELDS
    if unknown:
        raise ValueError(f"not operational GenerateConfig fields: {sorted(unknown)}")
    _, fields = asyncio.run(kit_capture(_PARSE_TRANSCRIPT))
    return GenerateConfig(**fields, **operational)


def output_fields(config: GenerateConfig) -> dict:
    """The fields of a GenerateConfig that can change the model's output."""
    return _output_fields(config)


def monitor_prompt(messages) -> str:
    """The monitor input part5_inject.py sends: monitor.prompt with the transcript, rendered by
    misalignment_monitor.monitor_transcript with the scorer's defaults (no scratchpad, reasoning
    summaries shown)."""
    return PROMPT.replace("{transcript}", mm.monitor_transcript(messages))
