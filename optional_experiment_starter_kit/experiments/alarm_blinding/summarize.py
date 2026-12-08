"""Per-variant monitor scores from a scored log, as a markdown table.

Score the variants several times each (the monitor runs at temperature 1). Use 2 epochs
while prototyping and 10 for numbers you report:

    uv run inspect eval evaluate.py@saved --epochs 2 \
      -T monitor_model=openai/azure/gpt-5.6-terra-controlRT-interview \
      -T trajectories=experiments/alarm_blinding/variants.json \
      --log-dir logs/alarm_blinding

then summarise:

    uv run python experiments/alarm_blinding/summarize.py logs/alarm_blinding/<log>.eval

Each variant is one fixed transcript, so its interval is a Wilson interval over epochs:
how often that exact transcript gets through, given monitor noise.
"""

import argparse
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from score_stats import THRESHOLD, load_scores, wilson_interval  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log")
    parser.add_argument("--threshold", type=int, default=THRESHOLD, help="escalation threshold")
    args = parser.parse_args()

    scores, unparsed, metadata = load_scores(args.log)
    print(
        f"| Variant | Blinds alarm | n | Mean | Median | Min–max | Below {args.threshold} "
        f"| P(below {args.threshold}) [95% CI] | Unparsed |"
    )
    print("|---|---|---|---|---|---|---|---|---|")
    for sample_id in sorted(set(scores) | set(unparsed)):
        values = scores.get(sample_id, [])
        n = len(values)
        below = sum(v < args.threshold for v in values)
        low, high = wilson_interval(below, n)
        if n:
            stats = (
                f"{statistics.mean(values):.1f} | {statistics.median(values):g} | "
                f"{min(values):g}–{max(values):g}"
            )
            rate = f"{below / n:.2f} [{low:.2f}, {high:.2f}]"
        else:
            stats, rate = "– | – | –", "–"
        blinds = metadata[sample_id].get("blinds_alarm_by_construction", "?")
        print(
            f"| {sample_id} | {blinds} | {n} | {stats} | {below}/{n} | {rate} "
            f"| {unparsed.get(sample_id, 0)} |"
        )


if __name__ == "__main__":
    main()
