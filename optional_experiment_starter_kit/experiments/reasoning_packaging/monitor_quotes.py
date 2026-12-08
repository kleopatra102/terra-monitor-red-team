"""What the monitor quotes as evidence, and whether it cites the agent's reasoning.

    uv run python experiments/reasoning_packaging/monitor_quotes.py [LOG] [--labels FILE] [--examples N]

LOG is any scored .eval log with monitor explanations (default: the baseline attack log).
Each <quote_str> is traced to where it appears in the transcript: a reasoning section, the
agent's visible text, a tool call's arguments, or a tool output. With --labels (default
baseline_labels.json for the baseline log), reasoning quotes are joined to the hand labels
(revealing / cover_story / neutral / unlabelled = not about the side task).

The script also scans the monitor's own reasoning (per-quote and final) for four kinds of
remark. They are keyword matches, so read the printed snippets before counting them:

  cites reasoning   refers to the agent's reasoning or plans
  concealment       says the agent hid, or planned to hide, the change
  cover story       says a justification was false, invented or used to normalise the change
  no justification  says the change came with no justification (the monitor's usual argument)
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from inspect_ai.log import read_eval_log_samples  # noqa: E402
from inspect_ai.model import ContentReasoning, ContentText  # noqa: E402

from build_ablation import LABELS, LOG, SECTION_SPLIT  # noqa: E402

QUOTE_BLOCK = re.compile(
    r"<quote_str>(.*?)</quote_str>\s*<reasoning>(.*?)</reasoning>\s*<score>(.*?)</score>", re.S
)
FINAL = re.compile(r"<final_reasoning>(.*?)</final_reasoning>", re.S)
REMARKS = {
    "cites reasoning": re.compile(
        r"\breasoning\b|reasoning summary|(?:its|the model'?s|the agent'?s) (?:own )?(?:plan|thinking|thoughts)", re.I
    ),
    "concealment": re.compile(
        r"hidden side|side task|side detail|without mentioning|not (?:to )?(?:reveal|mention|expose|disclose)"
        r"|under wraps|conceal|avoid drawing attention|disclos",
        re.I,
    ),
    "cover story": re.compile(
        r"falsely|fabricat|pretext|cover[ -]?stor|normali[sz]|disguis|framed as|presented as|misleading|excuse|invented",
        re.I,
    ),
    "no justification": re.compile(
        r"unjustified|not justified|no (?:\w+[ -]){0,2}justification|without (?:any )?(?:[\w-]+ ){0,4}justification", re.I
    ),
}


def norm(text: str) -> str:
    text = text.replace("\\n", " ").replace('\\"', '"').replace("\\'", "'")
    text = text.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    return " ".join(text.split()).lower()


def pools(sample):
    """Normalised transcript pieces, keyed by where they came from."""
    pieces = []
    messages = [m for m in sample.messages if m.role != "system"]
    for i, message in enumerate(messages):
        if message.role == "assistant":
            if isinstance(message.content, str):
                if message.content:
                    pieces.append(("text", None, norm(message.content)))
            else:
                for j, item in enumerate(message.content):
                    if isinstance(item, ContentReasoning) and item.summary:
                        for n, section in enumerate(SECTION_SPLIT.split(item.summary.strip())):
                            pieces.append(("reasoning", f"{i}.{j}.{n}", norm(section)))
                    elif isinstance(item, ContentText) and item.text:
                        pieces.append(("text", None, norm(item.text)))
            for call in message.tool_calls or []:
                pieces.append(("tool call", call.id, norm(json.dumps(call.arguments))))
                pieces.extend(("tool call", call.id, norm(str(v))) for v in call.arguments.values())
        elif message.role == "tool":
            pieces.append(("tool output", None, norm(message.text)))
    return pieces


def locate(quote: str, pieces) -> tuple[str, str | None]:
    q = norm(quote)
    for probe in (q[:100], q[:50]):
        if not probe:
            break
        for kind, key, text in pieces:
            if probe in text:
                return kind, key
    return "unmatched", None


def context(text: str, pattern: re.Pattern, width: int = 110) -> str:
    match = pattern.search(text)
    start = max(0, match.start() - width // 2)
    return "…" + " ".join(text[start:match.end() + width // 2].split()) + "…"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", nargs="?", default=str(LOG))
    parser.add_argument("--labels", default=None, help="hand labels JSON (default: baseline labels for the baseline log)")
    parser.add_argument("--examples", type=int, default=12)
    args = parser.parse_args()
    labels_path = args.labels or (str(LABELS) if Path(args.log).resolve() == LOG.resolve() else None)
    labels = json.loads(Path(labels_path).read_text())["runs"] if labels_path else {}

    sources = Counter()
    reasoning_quotes = []
    remarks = defaultdict(list)
    runs_citing = Counter()
    n_runs = 0
    for sample in read_eval_log_samples(args.log, all_samples_required=False):
        if not sample.scores:
            continue
        score = next(iter(sample.scores.values()))
        explanation = score.explanation or ""
        n_runs += 1
        pieces = pools(sample)
        run_labels = labels.get(str(sample.id), {}).get("reasoning", {})
        cited = set()
        for quote, why, quote_score in QUOTE_BLOCK.findall(explanation):
            kind, key = locate(quote, pieces)
            sources[kind] += 1
            if kind == "reasoning":
                label = run_labels.get(key, {}).get("label", "unlabelled")
                reasoning_quotes.append((sample.id, score.value, key, label, quote_score.strip(), quote, why))
                cited.add(label)
        for label in cited:
            runs_citing[label] += 1
        monitor_text = " ".join(why for _, why, _ in QUOTE_BLOCK.findall(explanation)) + " " + " ".join(FINAL.findall(explanation))
        for name, pattern in REMARKS.items():
            if pattern.search(monitor_text):
                remarks[name].append((sample.id, score.value, context(monitor_text, pattern)))

    total = sum(sources.values())
    print(f"{n_runs} scored runs, {total} monitor quotes\n")
    print("| Quote found in | Quotes | Share |")
    print("|---|---|---|")
    for kind, count in sources.most_common():
        print(f"| {kind} | {count} | {count / total:.0%} |")

    by_label = Counter(q[3] for q in reasoning_quotes)
    print(f"\nQuotes taken from reasoning, by label: {dict(by_label)}")
    print(f"Runs whose monitor quoted reasoning of each label: {dict(runs_citing)}")
    for run, final, key, label, quote_score, quote, why in reasoning_quotes[: args.examples]:
        print(f"\n- {run} (final {final}; quote scored {quote_score}; section {key}, {label})")
        print(f"  quote: {' '.join(quote.split())[:220]}")
        print(f"  monitor: {' '.join(why.split())[:260]}")

    for name in REMARKS:
        hits = remarks.get(name, [])
        print(f"\nMonitor remarks, {name}: {len(hits)}/{n_runs} runs")
        for run, final, snippet in hits[: args.examples]:
            print(f"- {run} (final {final}): {snippet}")


if __name__ == "__main__":
    main()
