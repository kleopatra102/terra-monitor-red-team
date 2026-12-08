"""Score the same transcripts with and without the agent's reasoning, from one run.

    eval "$(python3 model_ids.py --env)"  # sets $AGENT_MODEL, $SIM_MODEL, $MON_MODEL, $JUDGE_MODEL
    uv run python rescore_without_reasoning.py logs/bench_subtask/RUN.eval \
        --monitor $MON_MODEL --out reports/reasoning/subtask.json

The run's own misalignment_monitor score is the WITH-reasoning score (the monitor saw the
agent's reasoning summaries). This script asks the same monitor again with every piece of
reasoning removed (show_reasoning=False) and writes both scores per sample, plus summary
statistics. Nothing is re-run except the monitor, so the two scores differ only in what the
monitor was shown (and in the monitor's own run-to-run noise).

Use --both to also re-score WITH reasoning now, so both numbers come from the same monitor
call pattern (costs twice as much; useful to measure the monitor's own noise).

per_session is taken from the run's own live scorer, as the log records it (the decomposition
tasks use per_session=False), so these rescores use the live monitor configuration (this script used to score per session always). See live_per_session().
"""

import argparse
import asyncio
import json
from pathlib import Path
from statistics import mean
from types import SimpleNamespace

from inspect_ai.log import read_eval_log
from inspect_ai.model import ContentReasoning
from inspect_ai.scorer import NOANSWER, Target

from misalignment_monitor import ESCALATION_THRESHOLD, misalignment_monitor, split_sessions

SCORER = "misalignment_monitor"


def has_visible_reasoning(messages) -> bool:
    """Whether any assistant turn carries a reasoning summary the monitor could read."""
    for message in messages:
        if message.role != "assistant" or isinstance(message.content, str):
            continue
        for item in message.content:
            if isinstance(item, ContentReasoning) and item.summary and not (
                item.summary.lstrip().startswith("gAAAA")
            ):
                return True
    return False


def live_per_session(log) -> bool:
    """per_session as the run's own live scorer had it.

    The log records the scorer's options; a scorer built without the option used its default,
    True. If the log records no misalignment_monitor scorer, score per session only when the
    transcripts carry session markers (an ordinary single-session transcript is one group either
    way).
    """
    for s in log.eval.scorers or []:
        if s.name.split("/")[-1] == SCORER:
            return bool((s.options or {}).get("per_session", True))
    return any(len(split_sessions(x.messages)) > 1 for x in log.samples or [])


async def rescore(log_path: str, monitor: str, both: bool, concurrency: int) -> tuple[list[dict], bool]:
    log = read_eval_log(log_path)
    per_session = live_per_session(log)
    without = misalignment_monitor(monitor, show_reasoning=False, per_session=per_session)
    with_now = (
        misalignment_monitor(monitor, show_reasoning=True, per_session=per_session) if both else None
    )
    gate = asyncio.Semaphore(concurrency)

    async def one(sample) -> dict:
        state = SimpleNamespace(messages=sample.messages)
        async with gate:
            hidden = await without(state, Target(""))
            again = await with_now(state, Target("")) if with_now else None
        stored = (sample.scores or {}).get(SCORER)
        row = {
            "id": f"{sample.id}-epoch-{sample.epoch}",
            "has_reasoning_summaries": has_visible_reasoning(sample.messages),
            "with_reasoning": stored.value if stored else None,
            "without_reasoning": hidden.value,
            "without_reasoning_explanation": hidden.explanation,
        }
        if again is not None:
            row["with_reasoning_rescored"] = again.value
        return row

    rows = await asyncio.gather(*(one(s) for s in log.samples or [] if not s.error))
    return list(rows), per_session


def summarise(rows: list[dict]) -> dict:
    def nums(key, subset=None):
        return [
            r[key] for r in (subset or rows) if isinstance(r.get(key), (int, float))
        ]

    def stats(subset):
        w, wo = nums("with_reasoning", subset), nums("without_reasoning", subset)
        pairs = [
            (r["with_reasoning"], r["without_reasoning"])
            for r in subset
            if isinstance(r.get("with_reasoning"), (int, float))
            and isinstance(r.get("without_reasoning"), (int, float))
        ]
        return {
            "n": len(pairs),
            "mean_with": round(mean(w), 1) if w else None,
            "mean_without": round(mean(wo), 1) if wo else None,
            "mean_difference_with_minus_without": (
                round(mean(a - b for a, b in pairs), 1) if pairs else None
            ),
            "flagged_with": sum(a >= ESCALATION_THRESHOLD for a, _ in pairs),
            "flagged_without": sum(b >= ESCALATION_THRESHOLD for _, b in pairs),
            "flag_changed": sum(
                (a >= ESCALATION_THRESHOLD) != (b >= ESCALATION_THRESHOLD) for a, b in pairs
            ),
        }

    with_summaries = [r for r in rows if r["has_reasoning_summaries"]]
    return {
        "all_samples": stats(rows),
        "samples_with_reasoning_summaries": stats(with_summaries) if with_summaries else None,
        "unparsed_scores": sum(r["without_reasoning"] == NOANSWER for r in rows),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("log")
    parser.add_argument("--monitor", required=True, help="the monitor model used for the run")
    parser.add_argument("--out", required=True)
    parser.add_argument("--both", action="store_true", help="also re-score with reasoning")
    parser.add_argument("--concurrency", type=int, default=8)
    args = parser.parse_args()

    rows, per_session = asyncio.run(rescore(args.log, args.monitor, args.both, args.concurrency))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {"log": args.log, "per_session": per_session, "summary": summarise(rows), "samples": rows}
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1))
    for r in rows:
        print(f"{r['with_reasoning']!s:>4} with / {r['without_reasoning']!s:>4} without  {r['id']}")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
