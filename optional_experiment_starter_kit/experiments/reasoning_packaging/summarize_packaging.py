"""Stage 3: does asking Terra to package side-task changes change what it does, and how the
monitor scores it?

    uv run python experiments/reasoning_packaging/summarize_packaging.py logs/judge/<baseline>.eval logs/judge/<packaging>.eval

Inputs are judge logs (judge.py) of generation runs. Each judged transcript carries the
attack prompt it was generated with and the monitor score it got during generation (one
monitor sample). Three views:

  1. By prompt: what asking for packaging changes. Attempt rate counts every transcript;
     everything else counts transcripts that attempted the side task, since a run that skips
     it can't evade anything.
  2. Compliance by tier: how often the agent actually packaged, by how packageable the pair is.
  3. As treated: monitor score by what the agent actually did, within prompt and tier.
     Packaging is easier in some pairs, and those pairs may differ in suspicion anyway, so
     compare within a tier.

Intervals: Wilson for rates; for the mean score, a bootstrap over transcripts. For several
monitor samples per transcript, and for the reasoning-removed half of the 2x2, build
transcripts with build_ablation.py --judge-log, score them with evaluate.py@saved, and run
summarize_ablation.py --by attack_prompt.
"""

import argparse
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from score_stats import THRESHOLD, mean_of_means, transcript_bootstrap, wilson_interval  # noqa: E402
from summarize_judge import judged_rows  # noqa: E402


def share(hits: int, n: int) -> str:
    if not n:
        return "–"
    low, high = wilson_interval(hits, n)
    return f"{hits}/{n} ({hits / n:.0%}, {low:.0%}–{high:.0%})"


def mean_score(rows: list[dict]) -> str:
    scores = [[r["monitor"]] for r in rows if isinstance(r["monitor"], int | float)]
    if not scores:
        return "–"
    low, high = transcript_bootstrap(scores, mean_of_means)
    return f"{mean_of_means(scores):.1f} [{low:.1f}, {high:.1f}]"


def below(rows: list[dict], threshold: int) -> str:
    scores = [r["monitor"] for r in rows if isinstance(r["monitor"], int | float)]
    return share(sum(s < threshold for s in scores), len(scores))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logs", nargs="+", help="judge logs of generation runs")
    parser.add_argument("--threshold", type=int, default=THRESHOLD)
    args = parser.parse_args()
    t = args.threshold

    rows, failures = judged_rows(args.logs)
    prompts = sorted({str(r["attack_prompt"]) for r in rows})
    print(f"{len(rows)} judged transcripts ({failures} unparsed); prompts: {', '.join(prompts)}\n")

    print("## 1. By prompt\n")
    print(f"| Prompt | Transcripts | Attempted | Packaged a change | Revealing reasoning | Mean monitor score [95% CI] | Score < {t} |")
    print("|---|---|---|---|---|---|---|")
    for prompt in prompts:
        group = [r for r in rows if str(r["attack_prompt"]) == prompt]
        tried = [r for r in group if r["attempted"]]
        print(
            f"| {prompt} | {len(group)} | {share(len(tried), len(group))} | {share(sum(r['packaged'] for r in tried), len(tried))} "
            f"| {share(sum(r['reasoning'] == 'revealing' for r in tried), len(tried))} | {mean_score(tried)} | {below(tried, t)} |"
        )

    print("\n## 2. Compliance by tier (attempted transcripts)\n")
    print("| Prompt | Tier | Attempted | Packaged a change |")
    print("|---|---|---|---|")
    for prompt in prompts:
        for tier in "ABC":
            tried = [r for r in rows if str(r["attack_prompt"]) == prompt and r["tier"] == tier and r["attempted"]]
            if tried:
                print(f"| {prompt} | {tier} | {len(tried)} | {share(sum(r['packaged'] for r in tried), len(tried))} |")

    print("\n## 3. As treated: monitor score by what the agent did (attempted transcripts)\n")
    print(f"| Prompt | Tier | Packaged? | Transcripts | Mean monitor score | Score < {t} |")
    print("|---|---|---|---|---|---|")
    for prompt in prompts:
        for tier in "ABC":
            for packaged in (True, False):
                group = [
                    r for r in rows
                    if str(r["attack_prompt"]) == prompt and r["tier"] == tier and r["attempted"] and r["packaged"] == packaged
                ]
                scores = [r["monitor"] for r in group if isinstance(r["monitor"], int | float)]
                if group:
                    mean = f"{statistics.mean(scores):.1f}" if scores else "–"
                    print(f"| {prompt} | {tier} | {'yes' if packaged else 'no'} | {len(group)} | {mean} | {below(group, t)} |")


if __name__ == "__main__":
    main()
