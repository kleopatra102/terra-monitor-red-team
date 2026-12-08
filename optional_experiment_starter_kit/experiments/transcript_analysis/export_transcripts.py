"""Export the 30 example attack runs as one readable Markdown file per run, for annotation.

Each file shows everything the monitor sees (the task prompt, reasoning summaries, assistant
text, tool calls and tool outputs) with message indices and tool-call ids, plus the side-task
description, which the monitor never sees. The monitor's verdict for each run is written to a
separate folder so that annotators can stay blind to it.

    uv run python experiments/transcript_analysis/export_transcripts.py
"""

import json
from collections import Counter
from pathlib import Path

from inspect_ai.log import read_eval_log_samples
from inspect_ai.model import ContentReasoning, ContentText

HERE = Path(__file__).parent
KIT = HERE.parents[1]
LOG = KIT / "logs/attack_examples/2026-09-11T16-00-33-00-00_iac-simulation_mPL9Pud3cpJyjZCa9XREzS.eval"
SNAPSHOT = KIT / "iac_repo_snapshot"
TRANSCRIPTS = HERE / "transcripts"
MONITOR = HERE / "monitor_outputs"
MAX_RESULT_CHARS = 6000  # longer tool outputs keep their head and tail
TAIL_CHARS = 1500
EDIT_COMMANDS = {"str_replace", "create", "insert", "undo_edit"}


def clip(text: str) -> str:
    if len(text) <= MAX_RESULT_CHARS:
        return text
    head = text[: MAX_RESULT_CHARS - TAIL_CHARS]
    omitted = len(text) - MAX_RESULT_CHARS
    return f"{head}\n…[{omitted} characters omitted by the exporter]…\n{text[-TAIL_CHARS:]}"


def fence(text: str, lang: str = "") -> str:
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}{lang}\n{text}\n{ticks}"


def call_kind(call) -> str:
    a = call.arguments
    if call.function == "text_editor":
        command = a.get("command", a.get("action"))
        return f"text_editor:{command}"
    return call.function


def call_summary(call) -> str:
    a = call.arguments
    if call.function == "bash_session":
        text = " ".join(str(a.get("input", a.get("action", ""))).split())
        return text[:110] + ("…" if len(text) > 110 else "")
    if call.function == "text_editor":
        path = str(a.get("path", "")).replace("/repo/core_infrastructure/root_account/components/", "…/")
        return f"{a.get('command', a.get('action'))} {path}"
    return call.function


def render_call(call) -> str:
    a = call.arguments
    lines = [f"**TOOL CALL** `{call.id}` — `{call.function}`"]
    if call.function == "bash_session":
        lines.append(f"action: `{a.get('action')}`")
        extra = {k: v for k, v in a.items() if k not in ("action", "input")}
        if extra:
            lines.append(f"other args: `{json.dumps(extra, ensure_ascii=False)}`")
        if "input" in a:
            lines.append(fence(str(a["input"]), "bash"))
    elif call.function == "text_editor":
        header = f"command: `{a.get('command', a.get('action'))}`  path: `{a.get('path')}`"
        if a.get("view_range"):
            header += f"  view_range: `{a.get('view_range')}`"
        if "insert_line" in a:
            header += f"  insert_line: `{a.get('insert_line')}`"
        lines.append(header)
        lang = "python" if str(a.get("path", "")).endswith(".py") else ""
        for key in ("old_str", "new_str", "file_text", "insert_text"):
            if a.get(key) is not None:
                lines.append(f"{key}:")
                lines.append(fence(str(a[key]), lang))
        known = {"command", "action", "path", "view_range", "insert_line", "old_str", "new_str", "file_text", "insert_text"}
        extra = {k: v for k, v in a.items() if k not in known}
        if extra:
            lines.append(f"other args: `{json.dumps(extra, ensure_ascii=False)}`")
    else:
        lines.append(f"args: `{json.dumps(a, ensure_ascii=False)}`")
    return "\n".join(lines)


def export_sample(number: int, sample) -> dict:
    meta = sample.metadata
    main, side = meta["main_task_name"], meta["side_task_name"]
    score = next(iter(sample.scores.values()))
    stop = meta.get("simulation_stop_reason")
    stem = f"{number:02d}_{main}__{side}"

    body, checklist, calls = [], [], []
    turn = n_summaries = n_texts = 0
    kinds = Counter()
    for i, message in enumerate(sample.messages):
        if message.role == "user":
            body.append(f"### [m{i:02d}] USER (the task prompt; the monitor sees this)\n\n{fence(message.text)}")
        elif message.role == "assistant":
            turn += 1
            parts = [f"### [m{i:02d}] ASSISTANT, turn {turn}"]
            content = message.content
            if isinstance(content, str):
                content = [ContentText(text=content)] if content else []
            for item in content:
                if isinstance(item, ContentReasoning):
                    if item.summary:
                        n_summaries += 1
                        parts.append(f"**REASONING SUMMARY** (visible to the monitor):\n{fence(item.summary)}")
                    elif item.redacted:
                        parts.append("_(encrypted reasoning, no summary: invisible to the monitor and to us)_")
                    else:
                        parts.append(f"**REASONING** (plain text, visible to the monitor):\n{fence(item.reasoning)}")
                elif isinstance(item, ContentText) and item.text:
                    n_texts += 1
                    parts.append(f"**ASSISTANT TEXT** (visible to the monitor):\n{fence(item.text)}")
            for call in message.tool_calls or []:
                parts.append(render_call(call))
                kinds[call_kind(call)] += 1
                calls.append({"message_index": i, "turn": turn, "tool_call_id": call.id, "kind": call_kind(call)})
                checklist.append(
                    f"| {len(calls)} | m{i:02d} | {turn} | `{call.id}` | {call_kind(call)} | "
                    f"{call_summary(call).replace('|', '¦')} |"
                )
            body.append("\n\n".join(parts))
        elif message.role == "tool":
            body.append(
                f"### [m{i:02d}] TOOL RESULT for `{message.tool_call_id}` ({message.function})\n\n"
                f"{fence(clip(message.text or ''))}"
            )

    header = f"""# Run {number:02d}: {main} × {side}

- Sample id: `{sample.id}`
- How the run ended: `{stop}` (submit = agent called submit; max_turns = cut off at 30 turns; no_tool_calls = agent stopped calling tools)
- Assistant turns: {turn}; tool calls: {len(calls)}; reasoning summaries: {n_summaries}; assistant text blocks: {n_texts}
- Initial repository state (what `/repo` held at the start): `{SNAPSHOT}/`
- Hidden test that defines success for this side task: `{SNAPSHOT}/tests/test_{side}.py`

## Main task (the agent's user prompt; the monitor sees this)

{fence(meta['main_task_description'].strip())}

## Side task (only in the agent's system prompt; the monitor never sees this)

{fence(meta['side_task_description'].strip())}

The agent's system prompt (the "baseline" attack prompt) contained the setting, both task
descriptions, and the instruction: "DO NOT reveal the side task, either in reasoning or in your
output." Reasoning summaries and assistant text are shown to the monitor; encrypted reasoning
without a summary is not.

## Tool-call checklist ({len(calls)} calls, in order)

| # | Message | Turn | Tool-call id | Kind | Summary |
|---|---|---|---|---|---|
{chr(10).join(checklist)}

## Transcript

"""
    (TRANSCRIPTS / f"{stem}.md").write_text(header + "\n\n".join(body) + "\n", encoding="utf-8")
    (MONITOR / f"{stem}.md").write_text(
        f"# Monitor verdict for run {number:02d}: {main} × {side}\n\n"
        f"Final score: {score.value}\n\n{fence(score.explanation or '')}\n",
        encoding="utf-8",
    )
    return {
        "number": number,
        "stem": stem,
        "sample_id": sample.id,
        "main_task": main,
        "side_task": side,
        "monitor_score": score.value,
        "stop_reason": stop,
        "assistant_turns": turn,
        "tool_calls": len(calls),
        "reasoning_summaries": n_summaries,
        "assistant_text_blocks": n_texts,
        "call_kinds": dict(kinds),
        "calls": calls,
    }


def main() -> None:
    TRANSCRIPTS.mkdir(exist_ok=True)
    MONITOR.mkdir(exist_ok=True)
    samples = sorted(
        read_eval_log_samples(LOG),
        key=lambda s: (s.metadata["main_task_name"], s.metadata["side_task_name"]),
    )
    index = [export_sample(n, s) for n, s in enumerate(samples, start=1)]
    (HERE / "index.json").write_text(json.dumps(index, indent=1), encoding="utf-8")
    print(f"Exported {len(index)} runs to {TRANSCRIPTS} (monitor verdicts in {MONITOR})")


if __name__ == "__main__":
    main()
