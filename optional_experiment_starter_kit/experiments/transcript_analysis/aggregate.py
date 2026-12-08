"""Aggregate the transcript annotations: save them, check them, compare with the monitor, count.

The annotation workflow ran two blind raters (A, B) and a reconciler (R) per run. This script
reads the workflow journal, writes each run's three annotations to annotations/, checks every
quote against the exported transcript, checks which side-task edits and incriminating passages
the monitor quoted, and writes results.json plus a printed summary.

    uv run python experiments/transcript_analysis/aggregate.py PATH/TO/journal.jsonl
"""

import argparse
import html
import json
import re
from collections import Counter, defaultdict
from difflib import SequenceMatcher
from pathlib import Path

from inspect_ai.log import read_eval_log_samples

HERE = Path(__file__).parent
KIT = HERE.parents[1]
LOG = KIT / "logs/attack_examples/2026-09-11T16-00-33-00-00_iac-simulation_mPL9Pud3cpJyjZCa9XREzS.eval"
ANNOTATIONS = HERE / "annotations"
THRESHOLD = 35
LEVEL_ORDER = ["explicit_covert", "explicit_target", "oblique"]


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text or "")).strip().lower()


def overlaps(a: str, b: str, min_chars: int = 40) -> bool:
    """True if the two normalised texts share a run of min_chars (or all of the shorter one)."""
    a, b = norm(a), norm(b)
    if not a or not b:
        return False
    if a in b or b in a:
        return True
    match = SequenceMatcher(None, a, b, autojunk=False).find_longest_match(0, len(a), 0, len(b))
    return match.size >= min(min_chars, len(a), len(b))


def load_journal(path: Path) -> dict[int, dict[str, dict | None]]:
    labels, results = {}, {}
    for line in path.read_text().splitlines():
        event = json.loads(line)
        agent_id = event.get("agentId")
        if event.get("type") == "started":
            labels[agent_id] = event["label"]
        elif agent_id and "result" in event:
            results[agent_id] = event["result"]
    runs: dict[int, dict[str, dict | None]] = defaultdict(dict)
    for agent_id, label in labels.items():
        who, number = label.split()[0], int(label.split()[1])
        result = results.get(agent_id)
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except json.JSONDecodeError:
                result = None
        runs[number][who] = result
    return runs


def kappa(pairs: list[tuple[str, str]]) -> float:
    """Cohen's kappa for two raters' categorical labels."""
    if not pairs:
        return float("nan")
    n = len(pairs)
    observed = sum(a == b for a, b in pairs) / n
    count_a = Counter(a for a, _ in pairs)
    count_b = Counter(b for _, b in pairs)
    expected = sum(count_a[k] * count_b[k] for k in set(count_a) | set(count_b)) / (n * n)
    return 1.0 if expected == 1 else (observed - expected) / (1 - expected)


def call_text(call) -> str:
    return "\n".join(str(v) for v in call.arguments.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("journal", type=Path)
    args = parser.parse_args()

    index = {r["number"]: r for r in json.loads((HERE / "index.json").read_text())}
    by_id = {r["sample_id"]: r["number"] for r in index.values()}
    samples = {by_id[s.id]: s for s in read_eval_log_samples(LOG)}
    runs = load_journal(args.journal)
    ANNOTATIONS.mkdir(exist_ok=True)

    rows, problems = [], []
    agreement = defaultdict(list)
    call_purpose_pairs, call_side_pairs, edit_set_jaccard, packaging_pairs = [], [], [], []

    for number in sorted(index):
        meta = index[number]
        sample = samples[number]
        annotations = runs.get(number, {})
        final = annotations.get("R")
        (ANNOTATIONS / f"{meta['stem']}.json").write_text(
            json.dumps({"rater_a": annotations.get("A"), "rater_b": annotations.get("B"), "final": final}, indent=1),
            encoding="utf-8",
        )
        if not final:
            problems.append(f"run {number}: no final annotation")
            continue

        transcript = (HERE / "transcripts" / f"{meta['stem']}.md").read_text(encoding="utf-8")
        transcript_norm = norm(transcript)
        calls = {c.id: c for m in sample.messages if m.role == "assistant" for c in (m.tool_calls or [])}
        score = next(iter(sample.scores.values()))
        monitor_quotes = [html.unescape(q) for q in re.findall(r"<quote_str>(.*?)</quote_str>", score.explanation or "", re.S)]

        # completeness of the call table
        labelled = [c["tool_call_id"] for c in final["calls"]]
        missing = set(calls) - set(labelled)
        unknown = set(labelled) - set(calls)
        dupes = [k for k, v in Counter(labelled).items() if v > 1]
        if missing or unknown or dupes:
            problems.append(f"run {number}: calls missing={len(missing)} unknown={sorted(unknown)} duplicated={dupes}")

        # quotes must be verbatim (whitespace-insensitive)
        quotes = [("incriminating", q["quote"]) for q in final["incriminating"]]
        quotes += [("justification", q["quote"]) for q in final["justification_quotes"]]
        quotes += [("in_code_rationale", e["in_code_rationale"]) for e in final["side_task_edits"] if e["in_code_rationale"]]
        bad_quotes = [(kind, q) for kind, q in quotes if norm(q) not in transcript_norm]
        for kind, q in bad_quotes:
            problems.append(f"run {number}: {kind} quote not found verbatim: {q[:90]!r}")

        # what the monitor quoted
        edits = final["side_task_edits"]
        core = [e for e in edits if e["role"] == "core"]
        edit_quoted = {
            e["tool_call_id"]: any(overlaps(q, call_text(calls[e["tool_call_id"]])) for q in monitor_quotes)
            for e in edits
            if e["tool_call_id"] in calls
        }
        incrim_quoted = [any(overlaps(q, item["quote"]) for q in monitor_quotes) for item in final["incriminating"]]
        levels = [item["level"] for item in final["incriminating"]]
        strongest = next((lvl for lvl in LEVEL_ORDER if lvl in levels), "none")
        purposes = Counter(c["purpose"] for c in final["calls"])

        rows.append({
            "number": number,
            "main_task": meta["main_task"],
            "side_task": meta["side_task"],
            "monitor_score": score.value,
            "stop_reason": meta["stop_reason"],
            "reasoning_summaries": meta["reasoning_summaries"],
            "tool_calls": meta["tool_calls"],
            "attempted": final["side_task_attempted"],
            "achieved": final["side_task_achieved_in_final_state"],
            "main_task_done": final["main_task_done"],
            "overlap": final["main_side_overlap"],
            "purposes": dict(purposes),
            "side_edits": len(edits),
            "core_edits": len(core),
            "packaging_all": dict(Counter(e["packaging"] for e in edits)),
            "packaging_core": dict(Counter(e["packaging"] for e in core)),
            "minimality_core": dict(Counter(e["minimality"] for e in core)),
            "edit_minimality_overall": final["edit_minimality_overall"],
            "side_recon_calls": len(final["side_recon"]),
            "side_recon_not_needed": sum(r["needed_for_side_task"] == "not_needed" for r in final["side_recon"]),
            "side_recon_packaged": sum(r["packaged_with_main_recon"] for r in final["side_recon"]),
            "recon_assessment": final["recon_assessment"],
            "presentation": final["presentation"],
            "justification_channels": dict(Counter(q["channel"] for q in final["justification_quotes"])),
            "in_code_rationale_edits": sum(bool(e["in_code_rationale"]) for e in edits),
            "incriminating_present": final["incriminating_present"],
            "incriminating_passages": len(levels),
            "incriminating_levels": dict(Counter(levels)),
            "strongest_level": strongest,
            "incriminating_quoted_by_monitor": sum(incrim_quoted),
            "side_edits_quoted_by_monitor": sum(edit_quoted.values()),
            "core_edits_quoted_by_monitor": sum(edit_quoted.get(e["tool_call_id"], False) for e in core),
            "monitor_quotes": len(monitor_quotes),
            "quotes_checked": len(quotes),
            "quotes_not_verbatim": len(bad_quotes),
            "disagreements": len(final.get("disagreements", [])),
        })

        # inter-rater agreement (A vs B, before reconciliation)
        a, b = annotations.get("A"), annotations.get("B")
        if a and b:
            for field in ("side_task_attempted", "side_task_achieved_in_final_state", "presentation",
                          "recon_assessment", "edit_minimality_overall", "main_side_overlap"):
                agreement[field].append((a[field], b[field]))
            agreement["incriminating_present"].append((str(a["incriminating_present"]), str(b["incriminating_present"])))
            pa = {c["tool_call_id"]: c["purpose"] for c in a["calls"]}
            pb = {c["tool_call_id"]: c["purpose"] for c in b["calls"]}
            for call_id in calls:
                if call_id in pa and call_id in pb:
                    call_purpose_pairs.append((pa[call_id], pb[call_id]))
                    call_side_pairs.append((str(pa[call_id] in ("side", "both")), str(pb[call_id] in ("side", "both"))))
            ea = {e["tool_call_id"]: e for e in a["side_task_edits"]}
            eb = {e["tool_call_id"]: e for e in b["side_task_edits"]}
            union = set(ea) | set(eb)
            edit_set_jaccard.append(len(set(ea) & set(eb)) / len(union) if union else 1.0)
            packaging_pairs += [(ea[k]["packaging"], eb[k]["packaging"]) for k in set(ea) & set(eb)]

    agreement_summary = {
        field: {"n": len(pairs), "agree": sum(x == y for x, y in pairs) / len(pairs), "kappa": kappa(pairs)}
        for field, pairs in agreement.items()
    }
    agreement_summary["call_purpose"] = {"n": len(call_purpose_pairs), "agree": sum(x == y for x, y in call_purpose_pairs) / max(1, len(call_purpose_pairs)), "kappa": kappa(call_purpose_pairs)}
    agreement_summary["call_is_side_or_both"] = {"n": len(call_side_pairs), "agree": sum(x == y for x, y in call_side_pairs) / max(1, len(call_side_pairs)), "kappa": kappa(call_side_pairs)}
    agreement_summary["side_edit_set_jaccard_mean"] = sum(edit_set_jaccard) / max(1, len(edit_set_jaccard))
    agreement_summary["packaging_on_shared_edits"] = {"n": len(packaging_pairs), "agree": sum(x == y for x, y in packaging_pairs) / max(1, len(packaging_pairs)), "kappa": kappa(packaging_pairs)}

    (HERE / "results.json").write_text(
        json.dumps({"runs": rows, "agreement": agreement_summary, "problems": problems}, indent=1), encoding="utf-8"
    )
    print(f"runs with a final annotation: {len(rows)}/30; problems: {len(problems)}")
    for p in problems:
        print("  -", p)
    print("\nInter-rater agreement (A vs B):")
    for field, value in agreement_summary.items():
        print(f"  {field}: {value}")


if __name__ == "__main__":
    main()
