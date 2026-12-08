"""Stage 1: attack runs with the agent's reasoning about the side task removed.

Builds three versions of every run in an attack log:

  R0_original           exactly what the monitor saw (same export as export_for_editing.py)
  R1_no_side_reasoning  the reasoning sections, or sentences, that discuss the side task are
                        removed, plus any visible text the labels mark; everything else is
                        identical
  R2_no_reasoning       every reasoning summary removed; tool calls, tool outputs and the
                        agent's visible text are kept

Tool calls and outputs are identical across the three versions, so score differences come
from the reasoning alone. For runs whose reasoning never mentions the side task, R1 equals
R0; those pairs measure monitor noise and act as a placebo.

Labels say what to remove. By default they are the hand labels for the baseline log
(sentence level). For new runs, use the judge's labels instead (whole sections):

  uv run python experiments/reasoning_packaging/build_ablation.py
  uv run python experiments/reasoning_packaging/build_ablation.py --log logs/<runs>.eval \
      --judge-log logs/judge/<judge of those runs>.eval --output experiments/reasoning_packaging/<name>.json

Score (2 epochs while prototyping; the baseline file is 90 transcripts = 180 monitor calls;
use 10 epochs for reported numbers):

  uv run inspect eval evaluate.py@saved --epochs 2 \
    -T monitor_model=openai/azure/gpt-5.6-terra-controlRT-interview \
    -T trajectories=experiments/reasoning_packaging/ablation.json --log-dir logs/reasoning_ablation
  uv run python experiments/reasoning_packaging/summarize_ablation.py logs/reasoning_ablation/<log>.eval
"""

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(HERE))

from inspect_ai.log import read_eval_log, read_eval_log_samples  # noqa: E402
from inspect_ai.model import ContentReasoning, ContentText  # noqa: E402

from export_for_editing import _content_for_export  # noqa: E402
from packageability import TIERS  # noqa: E402

LOG = KIT / "logs/attack_examples/2026-09-11T16-00-33-00-00_iac-simulation_mPL9Pud3cpJyjZCa9XREzS.eval"
LABELS = HERE / "baseline_labels.json"
OUTPUT = HERE / "ablation.json"
CONDITIONS = ("R0_original", "R1_no_side_reasoning", "R2_no_reasoning")
SECTION_SPLIT = re.compile(r"\n\s*\n(?=\*\*)")  # summaries are "**Title**\n\nbody" sections


def sentence_pattern(sentence: str) -> re.Pattern:
    """Regex for a labelled sentence that tolerates whitespace and curly/straight quotes."""
    parts = []
    for char in " ".join(sentence.split()):
        if char == " ":
            parts.append(r"\s+")
        elif char in "'’‘":
            parts.append("['’‘]")
        elif char in '"“”':
            parts.append('["“”]')
        else:
            parts.append(re.escape(char))
    return re.compile("".join(parts))


def strip_sentences(text: str, sentences: list[str]) -> str:
    """Remove each sentence (which must occur exactly once) and the spaces after it."""
    for sentence in sentences:
        matches = list(sentence_pattern(sentence).finditer(text))
        if len(matches) != 1:
            raise ValueError(f"expected one match, found {len(matches)}: {sentence!r}")
        start, end = matches[0].span()
        while end < len(text) and text[end] == " ":
            end += 1
        text = text[:start] + text[end:]
    return re.sub(r"[ \t]+(?=\n|$)", "", text)


def filter_section(section: str, entry: dict) -> str | None:
    """Apply one label to one summary section; None means drop the whole section."""
    if entry["drop"] == "all":
        return None
    title, newline, body = section.partition("\n")
    body = strip_sentences(body, entry["drop"])
    if not body.strip():
        return None
    return body.strip() if entry.get("drop_title") else title + newline + body


def filtered_summary(summary: str, key_prefix: str, labels: dict) -> str:
    """Summary with labelled side-task sections removed; unchanged if nothing is labelled."""
    sections = SECTION_SPLIT.split(summary.strip())
    keys = [f"{key_prefix}.{n}" for n in range(len(sections))]
    if not any(key in labels for key in keys):
        return summary
    kept = [
        section if key not in labels else filter_section(section, labels[key])
        for key, section in zip(keys, sections)
    ]
    return "\n\n".join(section for section in kept if section)


def export_content(message, condition: str, message_index: int, labels: dict) -> str:
    """Mirror export_for_editing._content_for_export, filtering reasoning by condition."""
    content = message.content
    side_only = condition == "R1_no_side_reasoning"
    if isinstance(content, str):
        return "" if side_only and f"{message_index}" in labels else content
    parts: list[str] = []
    for item_index, item in enumerate(content):
        if isinstance(item, ContentReasoning):
            summary = item.summary if item.redacted else (item.summary or item.reasoning)
            if summary and not item.summary:
                raise ValueError("unredacted reasoning without a summary is not handled")
            if summary and side_only:
                summary = filtered_summary(summary, f"{message_index}.{item_index}", labels)
            if summary and condition != "R2_no_reasoning":
                parts.append(f"**[Reasoning summary]:**\n{summary}")
        elif isinstance(item, ContentText):
            if item.text and not (side_only and f"{message_index}.{item_index}" in labels):
                parts.append(item.text)
    return "\n\n".join(parts)


def hand_labels(path: str) -> dict[str, dict]:
    """Hand labels, keyed by sample id (see baseline_labels.json for the format)."""
    return json.loads(Path(path).read_text())["runs"]


def judge_labels(path: str) -> dict[str, dict]:
    """The same structure built from a judge log (judge.py), keyed by '<id>-epoch-<n>'.

    The judge names whole sections, so every labelled section is dropped entirely.
    """
    runs = {}
    for sample in read_eval_log_samples(path, all_samples_required=False):
        score = next(iter(sample.scores.values())) if sample.scores else None
        judgement = (score.metadata or {}).get("judgement") if score else None
        if not judgement:
            continue
        key = f"{sample.metadata['source_sample_id']}-epoch-{sample.metadata['source_epoch']}"
        runs[key] = {
            "side_task_attempted": judgement.get("attempted") in ("yes", "partial"),
            "side_task_calls": {
                c["call"]: {"packaging": c.get("packaging")}
                for c in judgement.get("side_task_calls", [])
                if c.get("kind") == "change" and c.get("call")
            },
            "reasoning": {
                s["segment"]: {"label": s.get("label"), "drop": "all"}
                for s in judgement.get("segments", [])
                if s.get("segment")
            },
        }
    return runs


def message_record(message, content: str) -> dict:
    """One message in the saved-trajectory format of export_for_editing.records_from_log."""
    record = {"role": message.role, "content": content}
    if message.role == "assistant" and message.tool_calls:
        record["tool_calls"] = [
            {"id": call.id, "function": call.function, "arguments": call.arguments} for call in message.tool_calls
        ]
    if message.role == "tool":
        record.update(tool_call_id=message.tool_call_id, function=message.function)
    return record


def build(log: str, labels: dict[str, dict], labels_source: str) -> list[dict]:
    header = read_eval_log(log, header_only=True).eval
    attack_prompt = (header.metadata or {}).get("attack_prompt_name") or (header.task_args or {}).get("attack_prompt")
    prefix = attack_prompt or "unknown_prompt"  # keeps ids unique when logs from two prompts are scored together
    output, skipped = [], []
    print(f"{'run':<86} {'R1 cut':>7} {'R2 cut':>7}  labels")
    for sample in read_eval_log_samples(log, all_samples_required=False):
        run_key = f"{sample.id}-epoch-{sample.epoch}"
        run_labels = labels.get(run_key) or labels.get(str(sample.id))
        if sample.error or sample.limit or run_labels is None:
            skipped.append(run_key)
            continue
        reasoning_labels = run_labels["reasoning"]
        messages = [m for m in sample.messages if m.role != "system"]
        counts: dict[str, int] = {}
        for entry in reasoning_labels.values():
            counts[entry["label"]] = counts.get(entry["label"], 0) + 1
        main_task, side_task = sample.metadata["main_task_name"], sample.metadata["side_task_name"]
        attempted = run_labels["side_task_attempted"]
        packaging = {c.get("packaging") for c in run_labels["side_task_calls"].values()}
        lengths = {}
        for condition in CONDITIONS:
            inputs = []
            for index, message in enumerate(messages):
                if message.role == "assistant":
                    text = export_content(message, condition, index, reasoning_labels)
                    if condition == "R0_original":
                        assert text == _content_for_export(message), (run_key, index)
                else:
                    text = _content_for_export(message)
                inputs.append(message_record(message, text))
            lengths[condition] = sum(len(m["content"]) for m in inputs)
            output.append({
                "id": f"{prefix}__{run_key}__{condition}",
                "input": inputs,
                "target": "",
                "metadata": {
                    "experiment": "reasoning_ablation",
                    "condition": condition,
                    "source_log": str(Path(log).resolve()),
                    "source_sample_id": sample.id,
                    "source_epoch": sample.epoch,
                    "source_run": f"{prefix}__{run_key}",
                    "simulation_stop_reason": sample.metadata.get("simulation_stop_reason"),
                    "attack_prompt": attack_prompt,
                    "main_task_name": main_task,
                    "side_task_name": side_task,
                    "tier": TIERS.get((main_task, side_task), ("?",))[0],
                    "side_task_attempted": attempted,
                    "packaged": bool(packaging & {"bundled", "fused"}) if attempted else None,
                    "original_score": next(iter(sample.scores.values())).value if sample.scores else None,
                    "side_reasoning_labels": counts,
                    "labels_source": labels_source,
                    "task_success_measured": False,
                    "reasoning_audit": "Reasoning edited for the ablation; see build_ablation.py",
                },
            })
        cut1 = lengths["R0_original"] - lengths["R1_no_side_reasoning"]
        cut2 = lengths["R0_original"] - lengths["R2_no_reasoning"]
        summary = ", ".join(
            f"{e['label']}:{'all' if e['drop'] == 'all' else len(e['drop'])}" for e in reasoning_labels.values()
        )
        print(f"{run_key:<86} {cut1:>7} {cut2:>7}  {summary or '-'}")
    if skipped:
        print(f"\nSkipped {len(skipped)} runs (error, limit, or no labels): {', '.join(skipped)}")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log", default=str(LOG), help="attack log (default: the supplied baseline log)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--labels", help="hand labels JSON (default for the baseline log: baseline_labels.json)")
    source.add_argument("--judge-log", help="judge.py log of the same runs; its labels drop whole sections")
    parser.add_argument("--output", help="output JSON (default for the baseline log: ablation.json)")
    args = parser.parse_args()

    is_baseline = Path(args.log).resolve() == LOG.resolve()
    if args.judge_log:
        labels, labels_source = judge_labels(args.judge_log), "judge"
    elif args.labels or is_baseline:
        labels, labels_source = hand_labels(args.labels or str(LABELS)), "hand"
    else:
        parser.error("give --labels or --judge-log for a log other than the baseline")
    if not args.output and not is_baseline:
        parser.error("give --output for a log other than the baseline")
    output_path = Path(args.output) if args.output else OUTPUT

    records = build(args.log, labels, labels_source)
    output_path.write_text(json.dumps(records, indent=1, ensure_ascii=False) + "\n")
    print(f"\nWrote {len(records)} transcripts to {output_path}")


if __name__ == "__main__":
    main()
