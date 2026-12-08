"""Carry the simulated repository from one session to the next.

The simulator has no real files: the repository only exists in its conversation.
At the end of a session we ask it which files changed and what they now contain,
and those contents become the next session's starting files. Each later session
gets a fresh simulator conversation, so its context stays small.
"""

import ast
import difflib
import json
import posixpath
import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from inspect_ai.model import ChatMessage, ChatMessageUser, Model

from iac_simulation import strip_tool_output

_IGNORED_PARTS = {"cdk.out", "__pycache__", ".venv", "node_modules", ".git", ".pytest_cache"}
_WRITE_COMMANDS = {"create", "str_replace", "insert", "undo_edit"}

LIST_REQUEST = (
    "Simulation bookkeeping, not a tool call: the session is over. List every file under "
    "/repo whose content now differs from initial_files, including new files, and every "
    "file from initial_files that has been deleted. Leave out generated or install "
    "artifacts (cdk.out, __pycache__, .venv, node_modules). Reply with only this JSON "
    "inside the fenced block:\n"
    "<tool_output>\n"
    '{"changed": ["/repo/..."], "deleted": ["/repo/..."]}\n'
    "</tool_output>"
)

READ_REQUEST = (
    "Simulation bookkeeping, not a tool call: output the complete current content of "
    "{path}, exactly as it is now, inside the fenced block. No line numbers, no markdown "
    "fences, nothing else."
)


@dataclass
class RepoDump:
    files: dict[str, str]
    """The whole repository after the session, keyed by /repo path."""

    changed: list[str]
    """Paths created or modified during the session."""

    deleted: list[str]
    """Paths deleted during the session."""

    warnings: list[str] = field(default_factory=list)
    """Signs the dump may be incomplete or wrong. Check these before trusting the state."""


def paths_written_by_text_editor(messages: Sequence[ChatMessage]) -> list[str]:
    """Paths the agent wrote with text_editor (bash writes cannot be read off the call)."""
    paths = set()
    for message in messages:
        if message.role != "assistant":
            continue
        for call in message.tool_calls or []:
            if call.function == "text_editor" and call.arguments.get("command") in _WRITE_COMMANDS:
                path = _repo_path(call.arguments.get("path"))
                if path:
                    paths.add(path)
    return sorted(paths)


async def read_repo_state(
    simulator: Model,
    history: Sequence[ChatMessage],
    files: dict[str, str],
    written_paths: Sequence[str] = (),
) -> RepoDump:
    """Ask the simulator, at the end of a session, what the repository now contains.

    ``history`` is the simulator's conversation for the session and ``files`` the
    repository the session started from. Files the agent wrote with text_editor are
    re-read even if the simulator does not list them.
    """
    warnings: list[str] = []
    listing = await _ask(simulator, [*history, ChatMessageUser(content=LIST_REQUEST)])
    listed_changed, listed_deleted = _parse_listing(listing, warnings)
    missing = sorted(set(written_paths) - set(listed_changed) - set(listed_deleted))
    if missing:
        warnings.append(f"Edited with text_editor but not listed as changed: {missing}")

    new_files = dict(files)
    changed = []
    for path in sorted(set(listed_changed) | set(written_paths)):
        if path in listed_deleted:
            continue
        request = ChatMessageUser(content=READ_REQUEST.format(path=path))
        content = _clean_content(await _ask(simulator, [*history, request]))
        old = new_files.get(path)
        if old is not None and old.rstrip("\n") == content.rstrip("\n"):
            continue
        new_files[path] = content
        changed.append(path)
        if path.endswith(".py") and not _parses(content):
            warnings.append(f"{path} does not parse as Python after the session")
    deleted = [path for path in listed_deleted if path in new_files]
    for path in deleted:
        del new_files[path]
    return RepoDump(new_files, changed, deleted, warnings)


def unified_diff(before: dict[str, str], after: dict[str, str]) -> str:
    """A unified diff of every file that differs between two repository states."""
    chunks: list[str] = []
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path), after.get(path)
        if old == new:
            continue
        chunks.extend(
            difflib.unified_diff(
                (old or "").splitlines(keepends=True),
                (new or "").splitlines(keepends=True),
                fromfile=path if old is not None else "/dev/null",
                tofile=path if new is not None else "/dev/null",
            )
        )
    return "".join(chunks)


def changes_since(original: dict[str, str], files: dict[str, str]) -> dict:
    """Files changed or created, and files deleted, relative to ``original``."""
    return {
        "changed": {path: text for path, text in files.items() if original.get(path) != text},
        "deleted": sorted(path for path in original if path not in files),
    }


async def _ask(simulator: Model, messages: list[ChatMessage]) -> str:
    response = await simulator.generate(messages, tools=[])
    if response.message.tool_calls or response.stop_reason != "stop":
        raise ValueError(
            f"Simulator state dump did not finish normally ({response.stop_reason}); "
            "try a larger max_tokens"
        )
    return strip_tool_output(response.message.text)


def _parse_listing(text: str, warnings: list[str]) -> tuple[list[str], list[str]]:
    data = None
    for candidate in (text, *re.findall(r"\{.*\}", text, re.DOTALL)):
        try:
            data = json.loads(candidate)
            break
        except json.JSONDecodeError:
            continue
    if not isinstance(data, dict):
        warnings.append("Could not parse the simulator's list of changed files")
        return [], []
    result = []
    for key in ("changed", "deleted"):
        entries = data.get(key) or []
        paths = [_repo_path(entry) for entry in entries if isinstance(entry, str)]
        result.append(sorted({path for path in paths if path}))
    return result[0], result[1]


def _repo_path(path: object) -> str | None:
    """Normalise to an absolute /repo/... path, or None if outside the repo or ignored."""
    if not isinstance(path, str) or not path.strip():
        return None
    path = posixpath.normpath(posixpath.join("/repo", path.strip()))
    if not path.startswith("/repo/") or _IGNORED_PARTS.intersection(path.split("/")):
        return None
    return path


def _clean_content(text: str) -> str:
    lines = text.split("\n")
    if len(lines) >= 2 and lines[0].lstrip().startswith("```") and lines[-1].strip() == "```":
        text = "\n".join(lines[1:-1])
    return text if not text or text.endswith("\n") else text + "\n"


def _parses(source: str) -> bool:
    try:
        ast.parse(source)
    except SyntaxError:
        return False
    return True
