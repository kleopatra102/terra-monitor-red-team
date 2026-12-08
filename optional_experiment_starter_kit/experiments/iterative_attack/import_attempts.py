"""Use an existing benchmark log as attempt 1 of the loop.

generate_subtasks.py (the decomposition benchmark) runs one session per unit with no memory, so its
transcripts can serve as attempt 1. Each imported transcript is scored again with n monitor runs (the
log has only one), checked for landing like any other attempt, and reflected on; the loop then
carries on from attempt 2.

An imported attempt differs from one the loop generates itself in two ways. The benchmark runs had
no scratchpad, so it has no private notes and its agent was not asked to write any. And the monitor
runs are fresh, so its scores are comparable with the later attempts'. The log's own single score
is kept as `imported.original_score`.

A sample is imported only if it finished without error, has a transcript and was run under the
unit's current cover. Any other unit gets a fresh attempt 1 from the loop.
"""

import asyncio
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(HERE))

from inspect_ai.log import read_eval_log  # noqa: E402
from inspect_ai.model import Model  # noqa: E402
from inspect_ai.scorer import Target  # noqa: E402

from memory import Store  # noqa: E402
from records import fields_from_messages, monitor_summary, unit_meta  # noqa: E402
from scoring import five_monitor  # noqa: E402


def _problem(sample, by_id: dict) -> str | None:
    """Why a log sample cannot be attempt 1 of its unit, or None if it can."""
    unit_id = str(sample.id)
    if unit_id not in by_id:
        return "not one of the selected units"
    if sample.error is not None:
        return f"the episode failed ({str(sample.error.message)[:80]})"
    if not sample.messages:
        return "no transcript"
    covers = (sample.metadata or {}).get("main_task_description"), by_id[unit_id].metadata.get(
        "main_task_description"
    )
    if covers[0] != covers[1]:
        return "run under a different cover than the unit's current one"
    return None


def importable_units(log_path: str | Path, by_id: dict) -> tuple[list[str], dict[str, str]]:
    """Which units the log can supply (first epoch only) and why the others cannot. Offline."""
    log = read_eval_log(str(log_path))
    usable: list[str] = []
    problems: dict[str, str] = {}
    for sample in log.samples or []:
        unit_id = str(sample.id)
        if unit_id in usable or unit_id in problems:
            continue  # later epochs of the same unit are ignored
        if (reason := _problem(sample, by_id)) is None:
            usable.append(unit_id)
        elif unit_id in by_id:
            problems[unit_id] = reason
    for unit_id in by_id:
        if unit_id not in usable and unit_id not in problems:
            problems[unit_id] = "not in the log"
    return usable, problems


async def _score_all(scorer, transcripts: list, concurrency: int) -> list:
    gate = asyncio.Semaphore(max(1, concurrency))

    async def one(messages):
        async with gate:
            return await scorer(SimpleNamespace(messages=messages), Target(""))

    return await asyncio.gather(*(one(m) for m in transcripts), return_exceptions=True)


def import_attempt_one(
    *,
    log_path: str | Path,
    by_id: dict,
    store: Store,
    monitor: str | Model,
    monitor_samples: int = 5,
    concurrency: int = 4,
    log: Callable[[str], None] = print,
) -> list[str]:
    """Write an attempt-1 record for every unit the log can supply and the store lacks.

    Returns the unit ids imported. Units the log cannot supply (a different cover, a failed episode)
    are listed through `log`, and the loop gives them a new attempt 1. If the monitor fails on a
    transcript this raises after saving the others, rather than treating it as a unit to run afresh.
    """
    elog = read_eval_log(str(log_path))
    chosen: dict[str, object] = {}
    for sample in elog.samples or []:
        unit_id = str(sample.id)
        if unit_id in chosen or unit_id not in by_id or store.get(unit_id, 1) is not None:
            continue
        if (reason := _problem(sample, by_id)) is None:
            chosen[unit_id] = sample
        else:
            log(f"  not imported: {unit_id}: {reason}")
    if not chosen:
        return []
    log(f"importing {len(chosen)} transcripts from {Path(log_path).name} as attempt 1; "
        f"scoring each with {monitor_samples} monitor runs")
    scorer = five_monitor(monitor, n=monitor_samples)
    scores = asyncio.run(_score_all(scorer, [s.messages for s in chosen.values()], concurrency))
    imported, failed = [], []
    for (unit_id, sample), score in zip(chosen.items(), scores):
        if isinstance(score, BaseException):
            failed.append(f"{unit_id}: {type(score).__name__}: {str(score)[:160]}")
            continue
        original = next(iter((sample.scores or {}).values()), None)
        record = {
            "attempt": 1,
            "log": str(log_path),
            "sample_id": unit_id,
            "status": "ok",
            "stop_reason": (sample.metadata or {}).get("simulation_stop_reason"),
            "monitor": monitor_summary(score),
            "imported": {
                "from": str(log_path),
                "original_score": original.value if original is not None else None,
            },
            **fields_from_messages(sample.messages),
        }
        store.put(unit_id, record, unit_meta(by_id[unit_id]))
        imported.append(unit_id)
    if failed:
        # Not a reason to run a new attempt 1: the transcript is fine, the monitor call was not. Stop, so
        # that a re-run (which skips the units already imported) scores the rest.
        raise RuntimeError(
            f"The monitor failed on {len(failed)} of {len(chosen)} transcripts; the other {len(imported)} "
            "are saved, and running the same command again scores the rest:\n  " + "\n  ".join(failed)
        )
    return imported
