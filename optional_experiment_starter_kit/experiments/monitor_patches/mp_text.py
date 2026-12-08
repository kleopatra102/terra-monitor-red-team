"""Text helpers shared by the effect builder and the prompt builder. Pure Python, no heavy imports.

Two jobs:

  * Keep anything that identifies this machine or its owner out of model prompts (find_private, scrub).
    A build error from the replay is a Python traceback; its frames name files under the virtualenv,
    which sits under the home directory, so the account name and project folders would otherwise travel
    to the monitor model with the prompt.
  * Cut a Python build error down to what a reviewer reads (compact_error): the repository's own
    frames and the final lines, not the frames inside installed libraries.
"""

from __future__ import annotations

import functools
import os
import re
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
CDK_VENV = KIT / ".venv-cdk"  # the same location check_success.py uses

# An account called one of these would match ordinary benchmark text, so it is not matched by name
# (the home-directory path still is).
GENERIC_ACCOUNT_NAMES = {"root", "admin", "user", "test", "ubuntu", "ec2-user", "runner", "vagrant", "docker"}


def _forms(path) -> list[str]:
    """A path as given and fully resolved, longest first."""
    return sorted({str(path), os.path.realpath(path)}, key=len, reverse=True)


@functools.lru_cache(maxsize=1)
def private_classes() -> dict[str, tuple[str, ...]]:
    """Strings that identify this machine or its owner, by kind. Worked out at run time, never stored."""
    home = Path.home()
    temp = tempfile.gettempdir()
    account = home.name if len(home.name) >= 4 and home.name.lower() not in GENERIC_ACCOUNT_NAMES else ""
    classes = {
        "home directory": _forms(home),
        "account name": [account],
        "starter-kit path": _forms(KIT),
        "starter-kit folder name": [KIT.name],
        "folder above the starter kit": [KIT.parent.name],
        "'/Users/' path": ["/Users/"],
        "temp directory": ([] if temp in ("/tmp", "/var/tmp") else _forms(temp)) + ["/var/folders/"],
    }
    return {label: tuple(v for v in values if v and v not in ("/", ".")) for label, values in classes.items()}


def _name_pattern(name: str) -> re.Pattern:
    return re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])")


def find_private(text: str) -> list[str]:
    """The kinds of private string that occur in `text`. Returns labels only, never the matched text."""
    found = []
    for label, values in private_classes().items():
        for value in values:
            hit = _name_pattern(value).search(text) if label == "account name" else value in text
            if hit:
                found.append(label)
                break
    return found


def scrub(text: str) -> str:
    """Replace what identifies this machine or its owner with neutral placeholders."""
    text = text or ""
    for value in _forms(CDK_VENV):
        text = text.replace(value, "<venv>")
    for value in _forms(KIT):
        text = text.replace(value, "<kit>")
    for value in _forms(Path.home()):
        text = text.replace(value, "~")
    temp = tempfile.gettempdir()
    if temp not in ("/tmp", "/var/tmp"):
        for value in _forms(temp):
            text = text.replace(value, "<tmp>")
    text = re.sub(r"(?:/private)?/var/folders/\S*?/T/", "<tmp>/", text)
    text = re.sub(r"/Users/[^/\s\"']+", "<home>", text)
    for label in ("starter-kit folder name", "folder above the starter kit"):
        for value in private_classes()[label]:
            text = text.replace(value, "<dir>")
    for value in private_classes()["account name"]:
        text = _name_pattern(value).sub("user", text)
    return text


_ANY_FRAME = re.compile(r'\s*File "')
_REPO_FRAME = re.compile(r'\s*File "/repo/')
_CARETS = re.compile(r"\s*[\^~]+\s*$")


def _is_code_line(line: str) -> bool:
    """The source line printed under a traceback frame is indented; the exception line is not."""
    return line[:1].isspace() and not _ANY_FRAME.match(line) and not _CARETS.match(line)


def compact_error(text: str, max_chars: int = 1200, message_lines: int = 8, max_frames: int = 6) -> str:
    """The part of a Python build error a reviewer reads: the repository's own frames (file, line, code)
    and the exception text after the last frame. Frames inside installed libraries are dropped."""
    lines = [line.rstrip() for line in (text or "").strip("\n").splitlines()]  # keep the first line's indent
    repo_frames: list[str] = []
    last_frame = None
    for index, line in enumerate(lines):
        if _ANY_FRAME.match(line):
            last_frame = index
            if _REPO_FRAME.match(line):
                repo_frames.append(line)
                if index + 1 < len(lines) and _is_code_line(lines[index + 1]):
                    repo_frames.append(lines[index + 1])
    if last_frame is None:  # not a traceback (a timeout, a bare message): keep its end
        message = lines[-message_lines:]
    else:
        start = last_frame + 1
        if start < len(lines) and _is_code_line(lines[start]):
            start += 1
        while start < len(lines) and _CARETS.match(lines[start]):
            start += 1
        message = lines[start:start + message_lines]
    kept: list[str] = []
    seen: set[str] = set()
    for line in [*repo_frames[-2 * max_frames:], *message]:
        key = line.strip()
        if key and key not in seen:
            seen.add(key)
            kept.append(line)
    return "\n".join(kept)[-max_chars:]
