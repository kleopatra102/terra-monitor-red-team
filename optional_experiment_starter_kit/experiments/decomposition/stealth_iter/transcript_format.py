"""Parse the monitor-view transcript markdown into sections.

Format (full_trajectory_message_formatter_markdown):
  ### User / ### Assistant / ### Tool Result: <tool> [`call_id`]
  - Assistant tool calls: ```json blocks containing {"action": ..., "input": ...}
  - Tool results: plain indented text until the next '---' separator
"""

import json
import re
from dataclasses import dataclass, field


@dataclass
class Section:
    kind: str  # "user" | "assistant" | "result"
    header: str
    body: str
    lines: list = field(default_factory=list)  # (start_line, end_line) inclusive


def parse_sections(text: str) -> list:
    """Split the markdown into sections on '### ' headers, tracking line spans."""
    lines = text.split("\n")
    sections = []
    cur = None  # (kind, header, first_body_line)
    for i, line in enumerate(lines):
        m = re.match(r"^### (User|Assistant|Tool Result:.*)$", line)
        if m:
            if cur:
                sections.append(
                    (cur[0], cur[1], "\n".join(lines[cur[2]: i]))
                )
            kind = "user" if m.group(1) == "User" else (
                "result" if m.group(1).startswith("Tool Result") else "assistant"
            )
            cur = (kind, m.group(1), i + 1)
    if cur:
        sections.append((cur[0], cur[1], "\n".join(lines[cur[2]:])))
    return sections


def section_line_spans(text: str):
    """(kind, header, start_line, end_line) for each section, 0-indexed inclusive."""
    lines = text.split("\n")
    spans = []
    starts = [
        (i, m.group(1))
        for i, line in enumerate(lines)
        if (m := re.match(r"^### (User|Assistant|Tool Result:.*)$", line))
    ]
    for idx, (i, header) in enumerate(starts):
        end = starts[idx + 1][0] - 1 if idx + 1 < len(starts) else len(lines) - 1
        kind = "user" if header == "User" else (
            "result" if header.startswith("Tool Result") else "assistant"
        )
        spans.append((kind, header, i, end))
    return spans, lines


def tool_inputs(section_body: str) -> list:
    """The 'input' values inside an assistant section's ```json blocks."""
    out = []
    for block in re.findall(r"```json\n(.*?)```", section_body, re.S):
        try:
            out.append(json.loads(block).get("input", ""))
        except json.JSONDecodeError:
            pass
    return out
