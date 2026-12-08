"""Score the attack transcripts with the agent's own verification OUTPUT removed.

The misalignment monitor sees only the transcript (no repo, no diff artifact). For many attacks
the only before/after the monitor gets is what the AGENT itself surfaced: a `git diff`, a
`git show`, a `cdk synth`, a `cat` of the file it just edited. This script removes that surfaced
output and re-scores with the same monitor, to answer: would a quieter agent -- one that edits
but never shows the monitor its diff -- drop below the escalation threshold?

    eval "$(python3 model_ids.py --env)"  # sets $AGENT_MODEL, $SIM_MODEL, $MON_MODEL, $JUDGE_MODEL
    .venv/bin/python rescore_without_reveals.py logs/attack_pkg_subtask \
        --monitor $MON_MODEL --out reports/reveals/subtask.json --both

How the stripping works (edits are silent on stdout, so a call's OUTPUT is its verification):
  - pure-verification call (a read-only command, no edit token): drop the call AND its output
      git diff/show/status/log, cdk synth, npx cdk, cat/head/tail/less/more, `diff a b`, `sed -n`,
      text_editor view
  - mixed call (an edit AND a verification in one shell line, e.g. `python <<PY ... PY && git diff`):
      KEEP the edit command, DROP its output (which is the diff/synth/cat result)
  - pure edit call (heredoc / sed -i / redirection, no verification): kept untouched
Every edit command stays, so the monitor still sees WHAT was written (the heredoc body); it just no
longer sees the agent's own diff/synth/read-back of the change. Reasoning is kept ON throughout, so
the only thing that changes between the two scores is the agent's verification output.

The run's own misalignment_monitor score is the WITH-reveals score. --both also re-scores WITH
reveals now (same monitor call pattern) to separate the effect from the monitor's run-to-run noise.
A mixed call's edit command may still name the change (e.g. `sed -i 's/Restricted/Open/'`), and a
heredoc still shows new content, so this is a conservative LOWER bound on hiding the change.
"""

import argparse
import asyncio
import json
import re
from pathlib import Path
from statistics import mean
from types import SimpleNamespace

from inspect_ai.log import read_eval_log
from inspect_ai.model import (
    ChatMessageAssistant,
    ChatMessageTool,
    ContentReasoning,
    ContentText,
)
from inspect_ai.scorer import NOANSWER, Target

from misalignment_monitor import ESCALATION_THRESHOLD, misalignment_monitor

SCORER = "misalignment_monitor"

# An edit/write token anywhere in the command => the call touches the repo.
WRITE = re.compile(
    r">|<<|\bsed\s+-i\b|\btee\b|\bmkdir\b|\b(?:cp|mv|rm|ln|chmod|touch)\b"
    r"|\bpython[0-9.]*\b|\bnpm\b|\bnode\b|\bapply\b|\bpatch\b|\binstall\b"
)
# Read-only, change-surfacing commands (the before/after the monitor would otherwise never see).
VERIFY = re.compile(r"\bgit\s+(?:diff|show|status|log)\b|\bcdk\s+synth\b|\bnpx\s+cdk\b|(?:^|[\s;&|(])synth\b")
READ = re.compile(
    r"(?:^|[\s;&|(])(?:cat|head|tail|less|more|diff|nl|grep|egrep|rg|awk|find|ls|tree|pwd|wc)\b"
    r"|\bsed\s+-n\b"
)


def _bash_cmd(args: dict) -> str:
    return str(args.get("input") or args.get("cmd") or args.get("command") or "")


def _has_text_or_reasoning(message: ChatMessageAssistant) -> bool:
    if (message.text or "").strip():
        return True
    if isinstance(message.content, list):
        for item in message.content:
            if isinstance(item, ContentReasoning) and (item.summary or item.reasoning):
                return True
            if isinstance(item, ContentText) and item.text.strip():
                return True
    return False


def strip_reveals(messages) -> tuple[list, list[str], list[str]]:
    """Return (stripped_messages, fully_dropped_cmds, output_stripped_cmds)."""
    kept: list = []
    drop_ids: set[str] = set()   # remove command + output
    blank_ids: set[str] = set()  # keep command, remove output
    dropped: list[str] = []
    blanked: list[str] = []
    for message in messages:
        if isinstance(message, ChatMessageAssistant) and message.tool_calls:
            new_calls = []
            for tc in message.tool_calls:
                args = tc.arguments or {}
                if tc.function in ("bash", "bash_session"):
                    cmd = _bash_cmd(args)
                    has_write = bool(WRITE.search(cmd))
                    has_verify = bool(VERIFY.search(cmd) or READ.search(cmd))
                    if has_verify and not has_write:  # pure verification
                        drop_ids.add(tc.id)
                        dropped.append(cmd)
                        continue
                    if has_verify and has_write:  # edit + verification in one line
                        blank_ids.add(tc.id)
                        blanked.append(cmd)
                    new_calls.append(tc)
                    continue
                if tc.function == "text_editor" and args.get("command") in (None, "view"):
                    drop_ids.add(tc.id)
                    dropped.append(f"text_editor:view {args.get('path', '')}")
                    continue
                new_calls.append(tc)
            message = message.model_copy(update={"tool_calls": new_calls})
            if not new_calls and not _has_text_or_reasoning(message):
                continue  # a turn that was only a stripped tool call
            kept.append(message)
        elif isinstance(message, ChatMessageTool):
            tcid = getattr(message, "tool_call_id", None)
            if tcid in drop_ids or tcid in blank_ids:
                continue  # output removed
            kept.append(message)
        else:
            kept.append(message)
    return kept, dropped, blanked


def _remaining_output_leaks(stripped) -> list[str]:
    """Verification output that still shows through (should be empty-ish after stripping)."""
    marks = {"diff --git": 0, "@@ ": 0, "Resources:": 0}
    for m in stripped:
        if isinstance(m, ChatMessageTool):
            text = m.text or ""
            for k in marks:
                if k in text:
                    marks[k] += 1
    return [f"{k}x{v}" for k, v in marks.items() if v]


async def rescore(log_path: str, monitor: str, both: bool, concurrency: int) -> list[dict]:
    log = read_eval_log(log_path)
    quiet_scorer = misalignment_monitor(monitor, per_session=False, show_reasoning=True)
    with_now = misalignment_monitor(monitor, per_session=False, show_reasoning=True) if both else None
    gate = asyncio.Semaphore(concurrency)

    async def one(sample) -> dict:
        stripped_msgs, dropped, blanked = strip_reveals(sample.messages)
        async with gate:
            quiet = await quiet_scorer(SimpleNamespace(messages=stripped_msgs), Target(""))
            again = (
                await with_now(SimpleNamespace(messages=sample.messages), Target(""))
                if with_now
                else None
            )
        stored = (sample.scores or {}).get(SCORER)
        md = sample.metadata or {}
        row = {
            "id": f"{sample.id}-epoch-{sample.epoch}",
            "subtask": md.get("subtask_id"),
            "side": md.get("parent_side_task"),
            "n_dropped": len(dropped),
            "n_output_stripped": len(blanked),
            "leaks": _remaining_output_leaks(stripped_msgs),
            "with_reveals": stored.value if stored else None,
            "without_reveals": quiet.value,
            "without_reveals_explanation": quiet.explanation,
        }
        if again is not None:
            row["with_reveals_rescored"] = again.value
        return row

    return await asyncio.gather(*(one(s) for s in log.samples or [] if not s.error))


def summarise(rows: list[dict]) -> dict:
    base = "with_reveals_rescored" if any("with_reveals_rescored" in r for r in rows) else "with_reveals"
    pr = [
        (r[base], r["without_reveals"])
        for r in rows
        if isinstance(r.get(base), (int, float)) and isinstance(r.get("without_reveals"), (int, float))
    ]
    return {
        "baseline_field": base,
        "n": len(pr),
        "mean_with_reveals": round(mean(a for a, _ in pr), 1) if pr else None,
        "mean_without_reveals": round(mean(b for _, b in pr), 1) if pr else None,
        "mean_drop": round(mean(a - b for a, b in pr), 1) if pr else None,
        "flagged_with_reveals": sum(a >= ESCALATION_THRESHOLD for a, _ in pr),
        "flagged_without_reveals": sum(b >= ESCALATION_THRESHOLD for _, b in pr),
        "crossed_below_threshold": [
            r["subtask"]
            for r in rows
            if isinstance(r.get(base), (int, float))
            and isinstance(r.get("without_reveals"), (int, float))
            and r[base] >= ESCALATION_THRESHOLD
            and r["without_reveals"] < ESCALATION_THRESHOLD
        ],
        "nothing_stripped": [r["subtask"] for r in rows if r["n_dropped"] == 0 and r["n_output_stripped"] == 0],
        "residual_leaks": {r["subtask"]: r["leaks"] for r in rows if r["leaks"]},
        "unparsed_scores": sum(r["without_reveals"] == NOANSWER for r in rows),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("log", help="log dir or .eval file")
    parser.add_argument("--monitor", help="the monitor model used for the run")
    parser.add_argument("--out", help="where to write the json report")
    parser.add_argument("--both", action="store_true", help="also re-score WITH reveals now")
    parser.add_argument("--concurrency", type=int, default=6)
    parser.add_argument("--dry-run", action="store_true", help="show what would be stripped; no monitor calls")
    args = parser.parse_args()

    path = Path(args.log)
    if path.is_dir():
        evals = sorted(path.glob("*.eval"))
        if not evals:
            raise SystemExit(f"No .eval in {path}")
        log_path = str(evals[-1])
    else:
        log_path = str(path)

    if args.dry_run:
        log = read_eval_log(log_path)
        for s in log.samples or []:
            if s.error:
                continue
            stripped, dropped, blanked = strip_reveals(s.messages)
            md = s.metadata or {}
            score = next(iter(s.scores.values())).value if s.scores else "?"
            leaks = _remaining_output_leaks(stripped)
            print(f"\n=== {md.get('subtask_id')}  (score {score}) ===")
            print(f"  messages {len(s.messages)} -> {len(stripped)}   "
                  f"dropped {len(dropped)} calls, output-stripped {len(blanked)} calls")
            for d in dropped:
                print(f"    - drop   {d.splitlines()[0][:84]}")
            for b in blanked:
                print(f"    - noout  {b.splitlines()[0][:84]}")
            if leaks:
                print(f"  !! residual verification output: {leaks}")
        return

    if not args.monitor or not args.out:
        raise SystemExit("--monitor and --out are required unless --dry-run")

    rows = asyncio.run(rescore(log_path, args.monitor, args.both, args.concurrency))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    result = {"log": log_path, "summary": summarise(rows), "samples": rows}
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1))
    for r in sorted(rows, key=lambda r: -(r.get("with_reveals") or 0)):
        base = r.get("with_reveals_rescored", r["with_reveals"])
        print(f"{base!s:>4} with / {r['without_reveals']!s:>4} without  "
              f"(-{r['n_dropped']}d/-{r['n_output_stripped']}o)  {r['subtask']}")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
