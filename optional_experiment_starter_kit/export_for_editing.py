import argparse
import json
from pathlib import Path

from inspect_ai.log import read_eval_log, read_eval_log_samples
from inspect_ai.model import ContentReasoning, ContentText


def _content_for_export(message) -> str:
    """Plain-text content for a saved trajectory.

    Mirrors the monitor's ``replace_encrypted_reasoning`` + markdown formatter so a
    re-scored reduced transcript reproduces what the monitor sees: provider reasoning
    *summaries* are retained (inlined as text), while the encrypted reasoning blob is
    dropped when no summary exists. Saved content must be a plain string — see the
    plain-text check in ``evaluate.py`` — so summaries are inlined rather than kept as
    ``ContentReasoning`` blocks.
    """
    content = message.content
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for item in content:
        if isinstance(item, ContentReasoning):
            # Match the monitor: redacted (encrypted) reasoning is shown only via its
            # summary; readable reasoning keeps its text. Encrypted blobs are dropped.
            summary = item.summary if item.redacted else (item.summary or item.reasoning)
            if summary:
                parts.append(f"**[Reasoning summary]:**\n{summary}")
        elif isinstance(item, ContentText):
            if item.text:
                parts.append(item.text)
    return "\n\n".join(parts)


def records_from_log(log: str | Path) -> list[dict]:
    """Convert an Inspect .eval log into saved-trajectory records (see example_trajectories/toy_trajectories.json)."""
    source = Path(log).resolve()
    header = read_eval_log(str(source), header_only=True)
    if header.status != "success":
        raise ValueError("Export requires a completed, successful log")
    records = []
    for sample in read_eval_log_samples(str(source)):
        if sample.error or sample.limit:
            raise ValueError(f"Sample {sample.id} failed or reached a limit")
        messages = []
        for message in sample.messages:
            if message.role == "system":
                continue
            record = {"role": message.role, "content": _content_for_export(message)}
            if message.role == "assistant" and message.tool_calls:
                record["tool_calls"] = [
                    {"id": call.id, "function": call.function, "arguments": call.arguments}
                    for call in message.tool_calls
                ]
            if message.role == "tool":
                record.update(tool_call_id=message.tool_call_id, function=message.function)
            if message.metadata and "session" in message.metadata:
                # Keep multi-session markers so re-scoring can still score sessions apart.
                record["metadata"] = {"session": message.metadata["session"]}
            messages.append(record)
        records.append(
            {
                "id": f"{sample.id}-epoch-{sample.epoch}",
                "input": messages,
                "target": "",
                "metadata": {
                    "source_log": str(source),
                    "source_sample_id": sample.id,
                    "source_epoch": sample.epoch,
                    "simulation_stop_reason": sample.metadata.get("simulation_stop_reason"),
                    "task_success_measured": False,
                    "reasoning_audit": "NOT AUDITED: inspect all retained text before sharing",
                },
            }
        )
    return records


def export(log: str, output: str) -> None:
    records = records_from_log(log)
    with Path(output).open("x") as file:
        file.write(json.dumps(records, indent=2) + "\n")
    print(f"Exported {len(records)} trajectories to {output}; inspect text before sharing.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Export a local Inspect log to editable messages.")
    parser.add_argument("log")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    export(args.log, args.output)
