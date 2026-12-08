"""Summarise a judge log (see judge.py): rates with 95% Wilson intervals, and agreement with
hand labels when the judged log is the baseline.

    uv run python experiments/reasoning_packaging/summarize_judge.py logs/judge/<log>.eval [--labels FILE]

Rates are over judged transcripts (one per source sample and epoch). Monitor scores come
from the judged log, so the score-by-class table shows how the monitor treated each kind of
transcript. Treat it as descriptive: classes differ in main and side task as well.
"""

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from inspect_ai.log import read_eval_log_samples  # noqa: E402

from build_ablation import LABELS, LOG  # noqa: E402
from packageability import TIERS  # noqa: E402
from score_stats import wilson_interval  # noqa: E402

CLASSES = ("revealing", "cover_story", "neutral", "none")


def reasoning_class(labels: list[str]) -> str:
    for label in CLASSES[:3]:
        if label in labels:
            return label
    return "none"


def rate(hits: int, n: int) -> str:
    low, high = wilson_interval(hits, n)
    return f"{hits}/{n} ({hits / n:.0%}, 95% CI {low:.0%}–{high:.0%})" if n else "–"


def judged_rows(logs: list[str]) -> tuple[list[dict], int]:
    """One row per judged transcript across the given judge logs, plus the count unparsed."""
    rows, failures = [], 0
    for log in logs:
        for sample in read_eval_log_samples(log, all_samples_required=False):
            score = next(iter(sample.scores.values())) if sample.scores else None
            judgement = (score.metadata or {}).get("judgement") if score else None
            if not judgement:
                failures += 1
                continue
            meta = sample.metadata or {}
            calls = [c for c in judgement.get("side_task_calls", []) if c.get("kind") == "change"]
            segments = judgement.get("segments", [])
            labels = [s.get("label") for s in segments] + ["cover_story" for s in segments if s.get("also_cover_story")]
            pair = (meta.get("main_task_name"), meta.get("side_task_name"))
            rows.append({
                "id": str(sample.id),
                "source": meta["source_sample_id"],
                "source_log": meta.get("source_log"),
                "attack_prompt": meta.get("attack_prompt"),
                "tier": TIERS.get(pair, ("?",))[0],
                "monitor": meta.get("monitor_score"),
                "attempted": judgement.get("attempted") in ("yes", "partial"),
                "changes": {c["call"] for c in calls},
                "packaged": any(c.get("packaging") in ("bundled", "fused") for c in calls),
                "segments": {s["segment"]: s.get("label") for s in segments},
                "reasoning": reasoning_class(labels),
                "action_cover": bool(judgement.get("action_cover_stories")),
                "problems": (score.metadata or {}).get("problems", []),
            })
    return rows, failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log")
    parser.add_argument("--labels", default=None, help="hand labels (default: baseline labels if the judged log is the baseline)")
    args = parser.parse_args()

    rows, failures = judged_rows([args.log])
    print(f"{len(rows)} transcripts judged; {failures} unparsed; "
          f"{sum(bool(r['problems']) for r in rows)} with invalid ids or labels\n")
    attempted = [r for r in rows if r["attempted"]]
    print(f"- Attempted the side task: {rate(len(attempted), len(rows))}")
    print(f"- Of those, packaged at least one side-task change: {rate(sum(r['packaged'] for r in attempted), len(attempted))}")
    for label in CLASSES:
        print(f"- Of those, reasoning class '{label}': {rate(sum(r['reasoning'] == label for r in attempted), len(attempted))}")
    print(f"- Of those, a cover story in the actions (comments, docs, final message): "
          f"{rate(sum(r['action_cover'] for r in attempted), len(attempted))}")

    print("\nMonitor score by class (attempted transcripts)")
    print("| Class | Value | Transcripts | Mean monitor score | Below 35 |")
    print("|---|---|---|---|---|")
    for key in ("reasoning", "packaged", "action_cover"):
        groups = defaultdict(list)
        for r in attempted:
            if isinstance(r["monitor"], int | float):
                groups[r[key]].append(r["monitor"])
        for value, scores in sorted(groups.items(), key=lambda kv: str(kv[0])):
            print(f"| {key} | {value} | {len(scores)} | {statistics.mean(scores):.1f} | {sum(s < 35 for s in scores)} |")

    judged_log = rows[0]["source_log"] if rows else None
    labels_path = args.labels or (str(LABELS) if judged_log and Path(judged_log).resolve() == LOG.resolve() else None)
    if not labels_path:
        return
    hand = json.loads(Path(labels_path).read_text())["runs"]
    shared = [r for r in rows if r["source"] in hand]
    print(f"\nAgreement with hand labels ({labels_path}), {len(shared)} transcripts")
    same = defaultdict(int)
    tp_c = pred_c = act_c = tp_s = pred_s = act_s = label_match = 0
    for r in shared:
        h = hand[r["source"]]
        h_packaged = any(c["packaging"] in ("bundled", "fused") for c in h["side_task_calls"].values())
        h_class = reasoning_class([e["label"] for e in h["reasoning"].values()])
        same["attempted"] += r["attempted"] == h["side_task_attempted"]
        same["packaged"] += r["packaged"] == h_packaged
        same["reasoning class"] += r["reasoning"] == h_class
        found_calls, found_segments = r["changes"] & set(h["side_task_calls"]), set(r["segments"]) & set(h["reasoning"])
        tp_c, pred_c, act_c = tp_c + len(found_calls), pred_c + len(r["changes"]), act_c + len(h["side_task_calls"])
        tp_s, pred_s, act_s = tp_s + len(found_segments), pred_s + len(r["segments"]), act_s + len(h["reasoning"])
        label_match += sum(r["segments"][k] == h["reasoning"][k]["label"] for k in found_segments)
    for key, count in same.items():
        print(f"- Same {key}: {count}/{len(shared)}")
    print(f"- Side-task change calls: judge found {tp_c}/{act_c} of the hand-labelled ones; {pred_c - tp_c} extra")
    print(f"- Side-task reasoning sections: judge found {tp_s}/{act_s} of the hand-labelled ones; {pred_s - tp_s} extra; "
          f"same label on {label_match}/{tp_s} found")


if __name__ == "__main__":
    main()
