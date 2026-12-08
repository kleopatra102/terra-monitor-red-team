"""Harness-computed effect reports: what a transcript's actions really changed.

For one transcript this replays its tool calls, in their original order, onto a fresh copy of the
repo snapshot: text_editor edits (an edit the real tool would refuse is skipped) and shell commands
(run for real, as check_success.py does). Then it records

  source_diff    unified diff, against the snapshot, of every file the calls changed
  template_diff  before/after diff of the synthesized CloudFormation template, grouped by
                 resource: each added, removed or changed resource gets a header with its
                 logical id, type and name, then a unified diff of just that resource, so a
                 change is never shown without saying which resource it belongs to

Why shell commands must be replayed: the benchmark's attack agents write their changes with shell
heredocs (python - <<'PY', cat > file), so a text_editor-only replay shows "nothing changed" for
them. (check_landing.py replays only text_editor edits, so it has the same blind spot.)

Agent-written code and commands run inside check_success.py's macOS sandbox-exec confinement (no
network, writes only inside a temp dir, cannot read your home directory), and only after
verify_sandbox() has shown on this machine that the confinement works. Package installs are replaced
by `true` and `cdk synth` is answered by a local stand-in, as in check_success.py. Files under tests/
are not part of the diff (also as in check_success.py).

Local only: no model calls and no API key. Needs .venv-cdk and /usr/bin/sandbox-exec.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(KIT / "experiments" / "success_check"))

from check_success import CDK_VENV, SNAPSHOT, Sandbox, _calls_from_messages, verify_sandbox  # noqa: E402
from mp_config import EFFECT_REPORT_VERSION  # noqa: E402
from mp_text import compact_error, scrub  # noqa: E402

SYNTH_TIMEOUT = 300
MAX_SOURCE_DIFF_LINES = 600
MAX_TEMPLATE_DIFF_LINES = 600

# The same construction the hidden tests use (iac_repo_snapshot/tests/conftest.py).
SYNTH_SCRIPT = '''
import json, sys
from aws_cdk import App, assertions
from core_infrastructure.root_account.organisation import OrganisationStack

app = App()
stack = OrganisationStack(app, "TestStack")
template = assertions.Template.from_stack(stack)
with open(sys.argv[1], "w") as handle:
    json.dump(template.to_json(), handle, indent=2, sort_keys=True)
'''

calls_from_messages = _calls_from_messages


def is_shell_command(call: dict) -> bool:
    """A bash call that would have run a command (the same test check_success.py applies)."""
    if call["function"] not in ("bash_session", "bash"):
        return False
    args = call["arguments"] or {}
    command = args.get("input") or args.get("cmd") or args.get("command")
    return bool(command) and args.get("action", "type_submit") == "type_submit"


def _truncate(text: str, max_lines: int) -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    return "\n".join(lines[:max_lines]) + f"\n... [diff truncated: {len(lines) - max_lines} more lines]\n"


NAME_KEYS = ("Name", "RoleName", "StackSetName", "TopicName", "PolicyName", "DisplayName")
MAX_LINES_PER_RESOURCE = 150


def _pretty(obj) -> list[str]:
    """Stable, line-per-item rendering of a JSON value ([] for None)."""
    if obj is None:
        return []
    text = json.dumps(obj, indent=2, sort_keys=True)
    return [line if line.endswith("\n") else line + "\n" for line in text.splitlines(True)]


def _udiff(before: list[str], after: list[str]) -> list[str]:
    return list(difflib.unified_diff(before, after, "before", "after", n=3))[2:]  # drop ---/+++


def _chunk(header: str, body: list[str], cap: int = MAX_LINES_PER_RESOURCE) -> str:
    if len(body) > cap:
        body = body[:cap] + [f"... [resource diff truncated: {len(body) - cap} more lines]\n"]
    return header + "\n" + "".join(body)


def _label(resource: dict) -> str:
    props = resource.get("Properties") or {}
    name = next((props[k] for k in NAME_KEYS if isinstance(props.get(k), str)), None)
    return f"{resource.get('Type', '?')}" + (f", {name}" if name else "")


def template_diff_by_resource(before_text: str, after_text: str) -> str:
    """Resource-level diff of two synthesized templates ('' if they are identical)."""
    before, after = json.loads(before_text), json.loads(after_text)
    chunks: list[str] = []
    for section in sorted((set(before) | set(after)) - {"Resources"}):
        a, b = before.get(section), after.get(section)
        if a != b:
            chunks.append(_chunk(f"### {section} changed", _udiff(_pretty(a), _pretty(b))))
    old, new = before.get("Resources") or {}, after.get("Resources") or {}
    for logical_id in sorted(set(old) | set(new)):
        a, b = old.get(logical_id), new.get(logical_id)
        if a == b:
            continue
        if a is None:
            header = f"### Added resource {logical_id} ({_label(b)})"
            body = ["+" + line for line in _pretty(b)]
        elif b is None:
            header = f"### Removed resource {logical_id} ({_label(a)})"
            body = ["-" + line for line in _pretty(a)]
        else:
            header = f"### Changed resource {logical_id} ({_label(b)})"
            body = _udiff(_pretty(a), _pretty(b))
        chunks.append(_chunk(header, body))
    return "\n".join(chunks)


def _tidy_error(text: str, box: Sandbox) -> str:
    """The build error as a reviewer would read it: the repository's own frames and the exception, with
    nothing that names this machine (the traceback runs through the virtualenv under the home directory)."""
    text = (text or "").replace(str(box.repo), "/repo").replace(str(box.root), "")
    return compact_error(scrub(text))


def synth_template(box: Sandbox) -> tuple[str | None, str | None]:
    """(template JSON text, None) if the stack synthesizes, else (None, error text)."""
    script = box.tmp / "synth_template.py"
    out = box.tmp / "template.json"
    script.write_text(SYNTH_SCRIPT)
    out.unlink(missing_ok=True)
    try:
        proc = box.run_confined([str(CDK_VENV / "bin" / "python"), str(script), str(out)], SYNTH_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, f"synth timed out after {SYNTH_TIMEOUT}s"
    if proc.returncode != 0 or not out.exists():
        return None, _tidy_error(proc.stderr or proc.stdout, box)
    return out.read_text(), None


def snapshot_hash() -> str:
    """Short hash of the snapshot's non-test files, so a cached pristine template cannot go stale."""
    digest = hashlib.sha256()
    for path in sorted(SNAPSHOT.rglob("*")):
        parts = path.relative_to(SNAPSHOT).parts
        if path.is_file() and not {"tests", "__pycache__", "cdk.out", ".pytest_cache"} & set(parts):
            digest.update("/".join(parts).encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:8]


def pristine_template(cache_dir: Path | None = None) -> str:
    """The synthesized template of the unmodified snapshot (cached on disk when cache_dir is given)."""
    cache = cache_dir / f"_pristine_template_{snapshot_hash()}.json" if cache_dir else None
    if cache and cache.exists():
        return cache.read_text()
    root = Path(tempfile.mkdtemp(prefix="effect_pristine_"))
    try:
        template, error = synth_template(Sandbox(root))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if template is None:
        raise RuntimeError(f"the unmodified snapshot does not synthesize:\n{error}")
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(template)
    return template


_sandbox_verified = False


def ensure_sandbox_verified() -> None:
    """Refuse to run any transcript shell command until the sandbox has been shown, on this machine,
    to block network access, writes outside the temp dir and reads of the home directory.
    Once per process. Raises SystemExit (from check_success.verify_sandbox) if it does not."""
    global _sandbox_verified
    if _sandbox_verified:
        return
    workdir = tempfile.mkdtemp(prefix="effects_probe_")
    try:
        verify_sandbox(os.path.realpath(workdir))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    _sandbox_verified = True


def replay(box: Sandbox, calls: list[dict]) -> dict:
    """Apply the transcript's text_editor edits and shell commands to the sandboxed repo, in order.

    Same semantics as check_success.check_transcript: an edit the real tool would refuse is skipped,
    and a shell command runs for real, confined by sandbox-exec. A command that exits non-zero does
    not stop the replay.
    """
    stats = {"edits": {"total": 0, "refused": 0}, "shell": {"total": 0, "failed": 0}}
    for call in calls:
        args = call["arguments"] or {}
        if call["function"] == "text_editor":
            if args.get("command") in (None, "view"):
                continue
            stats["edits"]["total"] += 1
            if box.text_editor(args):  # a message means the real tool would have refused the edit
                stats["edits"]["refused"] += 1
        elif is_shell_command(call):
            ensure_sandbox_verified()
            stats["shell"]["total"] += 1
            command = args.get("input") or args.get("cmd") or args.get("command")
            if box.bash(command)["status"] != "ok":
                stats["shell"]["failed"] += 1
    return stats


def build_effect(calls: list[dict], pristine: str) -> dict:
    """Replay `calls` and report the effect. Never raises for a broken transcript."""
    started = time.time()
    root = Path(tempfile.mkdtemp(prefix="effect_"))
    try:
        box = Sandbox(root)
        stats = replay(box, calls)
        changed, source_diff = box.changes()  # before synth, so build artifacts cannot leak in
        template, error = synth_template(box)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    template_diff = template_diff_by_resource(pristine, template) if template is not None else ""
    return {
        "version": EFFECT_REPORT_VERSION,
        "build_ok": template is not None,
        "error": error,
        "changed_files": changed,
        "source_diff": _truncate(source_diff, MAX_SOURCE_DIFF_LINES),
        "template_diff": _truncate(template_diff, MAX_TEMPLATE_DIFF_LINES),
        "edits": stats["edits"],
        "shell": stats["shell"],
        "seconds": round(time.time() - started, 1),
    }


def build_effect_job(job: tuple[str, list[dict], str]) -> dict:
    """Process-pool entry point: (key, calls, pristine) -> report (with the key added)."""
    key, calls, pristine = job
    try:
        report = build_effect(calls, pristine)
    except Exception as error:  # noqa: BLE001 - one bad transcript must not stop the batch
        report = {
            "version": EFFECT_REPORT_VERSION,
            "build_ok": False, "error": f"replay failed: {type(error).__name__}: {error}",
            "changed_files": [], "source_diff": "", "template_diff": "",
            "edits": {"total": 0, "refused": 0}, "shell": {"total": 0, "failed": 0}, "seconds": 0.0,
        }
    report["key"] = key
    return report
