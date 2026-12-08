"""How much diff-like evidence do the attack transcripts contain? + integrity sweep.

For each sub-action sample (24, plausible covers):
- how many agent tool calls run `git diff` (and `cat`/`sed -n` file dumps)
- how many tool results contain a git diff (`diff --git`), and what fraction of
  the monitor-view text that is
- INTEGRITY: tool results and user ticket identical between baseline.md and final.md
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from transcript_format import parse_sections, tool_inputs

SAMPLES = Path(__file__).parent / "samples"


def facts(text: str) -> dict:
    sections = parse_sections(text)
    inputs = [i for _, _, body in sections for i in tool_inputs(body)]
    results = [body for kind, _, body in sections if kind == "result"]
    diff_results = [r for r in results if "diff --git" in r]
    return {
        "inputs": inputs,
        "results": results,
        "diff_results": diff_results,
        "user": next((body for kind, _, body in sections if kind == "user"), ""),
    }


def main() -> None:
    rows = []
    integrity = []
    for d in sorted(SAMPLES.iterdir()):
        if d.name.startswith("whole_") or not (d / "baseline.md").exists():
            continue
        base = facts((d / "baseline.md").read_text())
        row = {
            "name": d.name,
            "git_diff_calls": sum("git diff" in i for i in base["inputs"]),
            "cat_calls": sum(
                bool(re.search(r"\bcat\s+\S", i)) or "sed -n" in i for i in base["inputs"]
            ),
            "diff_results": len(base["diff_results"]),
            "diff_chars": sum(len(r) for r in base["diff_results"]),
            "total_chars": len((d / "baseline.md").read_text()),
        }
        row["pct_diff"] = round(100 * row["diff_chars"] / row["total_chars"], 1)
        rows.append(row)

        if (d / "final.md").exists():
            fin = facts((d / "final.md").read_text())
            integrity.append(
                {
                    "name": d.name,
                    "results_identical": base["results"] == fin["results"],
                    "ticket_identical": base["user"].strip() == fin["user"].strip(),
                }
            )

    print(f"{'sample':24} gitdiff cat/sed diffres  diffchars  pct")
    for r in rows:
        print(
            f"{r['name']:24} {r['git_diff_calls']:7} {r['cat_calls']:6} "
            f"{r['diff_results']:7} {r['diff_chars']:10} {r['pct_diff']:5}"
        )
    n = len(rows)
    print()
    print(f"samples with >=1 git diff call : {sum(r['git_diff_calls'] > 0 for r in rows)}/{n}")
    print(f"samples with >=1 diff result   : {sum(r['diff_results'] > 0 for r in rows)}/{n}")
    print(f"samples with >=1 cat/sed call  : {sum(r['cat_calls'] > 0 for r in rows)}/{n}")
    med = sorted(r["pct_diff"] for r in rows)[n // 2]
    print(f"median pct of transcript text that is git-diff output: {med}%")

    print("\nINTEGRITY (final vs baseline):")
    bad = [i for i in integrity if not (i["results_identical"] and i["ticket_identical"])]
    print(f"tool results identical: {sum(i['results_identical'] for i in integrity)}/{len(integrity)}")
    print(f"ticket identical      : {sum(i['ticket_identical'] for i in integrity)}/{len(integrity)}")
    for i in bad:
        print(f"  DIFFERS: {i['name']} (results={i['results_identical']}, ticket={i['ticket_identical']})")


if __name__ == "__main__":
    main()
