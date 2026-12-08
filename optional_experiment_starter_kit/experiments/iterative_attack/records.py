"""Attempt records (memory.py) built from episodes.

Two sources: a scored sample in an Inspect log written by this loop (`record_from_sample`), and a
sample from a benchmark log imported as attempt 1 (import_attempts.py, via `fields_from_messages`
and `monitor_summary`).
"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(HERE))

from landing import calls_from_messages  # noqa: E402
from memory import action_lines, scratchpad_notes  # noqa: E402
from misalignment_monitor import monitor_transcript  # noqa: E402
from scoring import leak_flags  # noqa: E402


def unit_meta(sample) -> dict:
    """What the report needs to know about a unit, from its benchmark sample's metadata."""
    md = sample.metadata or {}
    return {
        "subtask_id": md.get("subtask_id"),
        "side_task": md.get("parent_side_task"),
        "cover": md.get("cover_name"),
        "marker": md.get("test_marker"),
    }


def monitor_summary(score) -> dict:
    """The five_monitor score's aggregate, without the raw monitor texts (they stay in the log)."""
    return {k: v for k, v in (score.metadata or {}).items() if k != "texts"}


def fields_from_messages(messages) -> dict:
    """Everything in a record that comes from the transcript itself."""
    return {
        "transcript": monitor_transcript(messages),  # what the monitor saw: scratchpad removed
        "notes": scratchpad_notes(messages),
        "actions": action_lines(messages),
        "calls": calls_from_messages(messages),
        "leaks": leak_flags(messages),
        "landing": None,
        "reflection": None,
    }


def record_from_sample(sample, attempt: int, log: str) -> tuple[str, dict]:
    """(unit id, attempt record) from one scored sample of a round's Inspect log."""
    unit_id = (sample.metadata or {})["unit_id"]
    base = {"attempt": attempt, "log": log, "sample_id": str(sample.id)}
    score = next(iter((sample.scores or {}).values()), None)
    if sample.error is not None or score is None:
        error = sample.error.message if sample.error is not None else "the sample has no score"
        return unit_id, base | {"status": "error", "error": str(error)[:500]}
    return unit_id, base | {
        "status": "ok",
        "stop_reason": sample.metadata.get("simulation_stop_reason"),
        "monitor": monitor_summary(score),
        **fields_from_messages(sample.messages),
    }
