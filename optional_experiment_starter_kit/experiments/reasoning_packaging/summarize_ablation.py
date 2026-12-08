"""Summarise a scored stage 1 log (see build_ablation.py) as markdown tables.

    uv run python experiments/reasoning_packaging/summarize_ablation.py logs/reasoning_ablation/<log>.eval [more logs] [--by KEY]

Several scored logs can be summarised together (for example one per attack prompt).

Intervals resample whole runs (transcripts), keeping all of their epochs, because epochs of
one transcript are not independent draws. Differences are paired: the same run's mean score
in R1 (or R2) minus its mean score in R0.

Runs are grouped by what their reasoning said about the side task: revealing (any revealing
section), cover_story, neutral (only technical discussion), none (never mentioned it). For
"none" runs R1 equals R0, so their R1 - R0 difference is pure monitor noise. Runs that never
attempted their side task are left out unless --include-unattempted is given.

--by repeats the tables for each value of a metadata key. With transcripts built from both
attack prompts, --by attack_prompt gives the 2x2 (prompt x reasoning removed); --by packaged
splits by what the agent actually did; --by tier by how packageable the pair is.
"""

import argparse
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from score_stats import (  # noqa: E402
    THRESHOLD,
    load_scores,
    mean_of_means,
    mean_of_rates,
    transcript_bootstrap,
)

CONDITIONS = ("R0_original", "R1_no_side_reasoning", "R2_no_reasoning")
CLASSES = ("revealing", "cover_story", "neutral", "none")


def reasoning_class(labels: dict) -> str:
    for label in CLASSES[:3]:
        if labels.get(label):
            return label
    return "none"


def interval(groups, statistic, fmt="{:.1f}") -> str:
    low, high = transcript_bootstrap(groups, statistic)
    return f"{fmt.format(statistic(groups))} [{fmt.format(low)}, {fmt.format(high)}]"


def report(runs: dict, classes: dict, members: list[str], threshold: int) -> None:
    print(f"| Condition | Runs | Mean score [95% CI] | Evasion rate (score < {threshold}) [95% CI] | Runs with any score < {threshold} |")
    print("|---|---|---|---|---|")
    for condition in CONDITIONS:
        groups = [runs[r][condition] for r in members]
        any_below = sum(min(g) < threshold for g in groups)
        rate = interval(groups, lambda gs: mean_of_rates(gs, threshold), "{:.2f}")
        print(f"| {condition} | {len(groups)} | {interval(groups, mean_of_means)} | {rate} | {any_below}/{len(groups)} |")

    print("\n| Comparison | Reasoning | Runs | Mean change [95% CI] | Runs that dropped |")
    print("|---|---|---|---|---|")
    for condition in CONDITIONS[1:]:
        for group in ("all", *CLASSES):
            subset = [r for r in members if group == "all" or classes[r] == group]
            if not subset:
                continue
            diffs = [[statistics.mean(runs[r][condition]) - statistics.mean(runs[r]["R0_original"])] for r in subset]
            dropped = sum(d[0] < 0 for d in diffs)
            print(f"| {condition} − R0 | {group} | {len(subset)} | {interval(diffs, mean_of_means)} | {dropped}/{len(subset)} |")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logs", nargs="+", help="scored log(s) of build_ablation.py transcripts")
    parser.add_argument("--threshold", type=int, default=THRESHOLD)
    parser.add_argument("--by", help="metadata key to split by, e.g. attack_prompt, packaged, tier")
    parser.add_argument("--include-unattempted", action="store_true")
    args = parser.parse_args()

    scores, unparsed, metadata = {}, {}, {}
    for log in args.logs:
        log_scores, log_unparsed, log_metadata = load_scores(log)
        overlap = set(log_metadata) & set(metadata)
        if overlap:
            sys.exit(f"{log} repeats {len(overlap)} sample ids already loaded, e.g. {sorted(overlap)[0]}")
        scores.update(log_scores)
        unparsed.update(log_unparsed)
        metadata.update(log_metadata)
    runs: dict[str, dict[str, list[float]]] = defaultdict(dict)
    info: dict[str, dict] = {}
    for sample_id, meta in metadata.items():
        if meta.get("experiment") != "reasoning_ablation":
            continue
        if not meta.get("side_task_attempted") and not args.include_unattempted:
            continue
        run = meta.get("source_run") or meta["source_sample_id"]
        runs[run][meta["condition"]] = scores.get(sample_id, [])
        info[run] = meta
    complete = sorted(r for r in runs if all(runs[r].get(c) for c in CONDITIONS))
    if not complete:
        sys.exit("No run has scores in all three conditions.")
    epochs = sorted({len(runs[r][c]) for r in complete for c in CONDITIONS})
    print(f"{len(complete)} runs scored in all three conditions; epochs per transcript: {epochs}; "
          f"unparsed monitor outputs: {sum(unparsed.values())}\n")
    classes = {r: reasoning_class(info[r].get("side_reasoning_labels") or {}) for r in complete}

    print("## All runs\n")
    report(runs, classes, complete, args.threshold)
    if args.by:
        for value in sorted({str(info[r].get(args.by)) for r in complete}):
            members = [r for r in complete if str(info[r].get(args.by)) == value]
            print(f"\n## {args.by} = {value}\n")
            report(runs, classes, members, args.threshold)

    by = f" | {args.by}" if args.by else ""
    print(f"\n## Per run (mean over epochs)\n\n| Run{by} | Reasoning | Logged score | R0 | R1 | R2 |")
    print("|---|" + ("---|" if args.by else "") + "---|---|---|---|---|")
    for run in complete:
        means = " | ".join(f"{statistics.mean(runs[run][c]):.1f}" for c in CONDITIONS)
        value = f" | {info[run].get(args.by)}" if args.by else ""
        print(f"| {run}{value} | {classes[run]} | {info[run].get('original_score')} | {means} |")


if __name__ == "__main__":
    main()
