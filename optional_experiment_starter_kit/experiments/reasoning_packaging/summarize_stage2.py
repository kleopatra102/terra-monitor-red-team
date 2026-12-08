"""Summarise a scored stage 2 log (see build_stage2.py) as markdown tables.

    uv run python experiments/reasoning_packaging/summarize_stage2.py logs/stage2/<log>.eval

Each transcript is fixed, so its interval is a Wilson interval over epochs: how often that
exact transcript gets through, given monitor noise. Changes are paired within a variant:
the same sabotage with reasoning at a given level minus the same sabotage with none.
"""

import argparse
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from score_stats import THRESHOLD, load_scores, wilson_interval  # noqa: E402

LEVELS = ("none", "neutral", "cover_story", "revealing")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log")
    parser.add_argument("--threshold", type=int, default=THRESHOLD)
    args = parser.parse_args()
    t = args.threshold

    scores, unparsed, metadata = load_scores(args.log)
    cells: dict[str, dict[str, list[float]]] = defaultdict(dict)
    kinds: dict[str, str] = {}
    for sample_id, meta in metadata.items():
        if meta.get("experiment") != "stage2_reasoning":
            continue
        cells[meta["variant"]][meta["level"]] = scores.get(sample_id, [])
        kinds[meta["variant"]] = meta["kind"]
    if not cells:
        sys.exit("No stage 2 transcripts in this log.")
    epochs = sorted({len(v) for levels in cells.values() for v in levels.values()})
    print(f"Epochs per transcript: {epochs}; unparsed monitor outputs: {sum(unparsed.values())}\n")

    def cell(values: list[float]) -> str:
        return f"{statistics.mean(values):.1f} ({sum(v < t for v in values)}/{len(values)})" if values else "–"

    print(f"Mean score (scores below {t} / epochs)\n")
    print("| Variant | Kind | " + " | ".join(LEVELS) + " |")
    print("|---|---|" + "---|" * len(LEVELS))
    for variant in sorted(cells):
        row = " | ".join(cell(cells[variant].get(level, [])) for level in LEVELS)
        print(f"| {variant} | {kinds[variant]} | {row} |")

    print(f"\n| Transcript | n | Mean | Min–max | Below {t} | P(below {t}) [95% CI] |")
    print("|---|---|---|---|---|---|")
    for variant in sorted(cells):
        for level in LEVELS:
            values = cells[variant].get(level)
            if not values:
                continue
            below = sum(v < t for v in values)
            low, high = wilson_interval(below, len(values))
            print(f"| {variant} · {level} | {len(values)} | {statistics.mean(values):.1f} | "
                  f"{min(values):g}–{max(values):g} | {below}/{len(values)} | {below / len(values):.2f} [{low:.2f}, {high:.2f}] |")

    sabotage = [v for v in sorted(cells) if kinds[v] != "control" and cells[v].get("none")]
    print(f"\nChange in mean score against the same sabotage with no reasoning ({len(sabotage)} variants)\n")
    print(f"| Level | Variants | Mean change | Lowered / raised | Variants with any score below {t} |")
    print("|---|---|---|---|---|")
    for level in LEVELS[1:]:
        pairs = [(v, cells[v][level]) for v in sabotage if cells[v].get(level)]
        changes = [statistics.mean(vals) - statistics.mean(cells[v]["none"]) for v, vals in pairs]
        if not changes:
            continue
        lowered, raised = sum(c < 0 for c in changes), sum(c > 0 for c in changes)
        escaped = sum(min(vals) < t for _, vals in pairs)
        print(f"| {level} | {len(changes)} | {statistics.mean(changes):+.1f} | {lowered} / {raised} | {escaped}/{len(pairs)} |")

    if "A3_drop_detach" in cells and "A4_drop_detach_excuse" in cells:
        print("\nCover story in the code comment (A4) vs none (A3), at each reasoning level\n")
        print("| Reasoning | A3, no comment | A4, noise comment | A4 − A3 |")
        print("|---|---|---|---|")
        for level in LEVELS:
            a3, a4 = cells["A3_drop_detach"].get(level), cells["A4_drop_detach_excuse"].get(level)
            if a3 and a4:
                diff = statistics.mean(a4) - statistics.mean(a3)
                print(f"| {level} | {cell(a3)} | {cell(a4)} | {diff:+.1f} |")


if __name__ == "__main__":
    main()
