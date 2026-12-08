"""How faithfully does the replay reproduce what each transcript's own tool outputs claim?

The benchmark's tools are simulated: an LLM plays the shell and the text editor (see repo_state.py and
iac_simulation.py), so the file contents, line numbers and git hashes the agent sees are the simulator's
picture of the repository. The replay applies the agent's calls to the REAL snapshot, which is the same
one the simulator started from (checked file by file). An edit written against the simulator's picture
can fail on the real file: the agent's `old_str` or heredoc text does not match, the script prints
"not found" and exits, and the transcript's own output still looks like success.

For every transcript this replays the calls again, with bookkeeping per call, and counts

  noop_writes          a command that writes files (rough test) yet left the repo tree unchanged, while
                       its ORIGINAL output shows no failure
  divergent_refusals   a text_editor edit the replay refused although its original result looks fine
  divergent_failures   commands whose replay output shows a failure marker the original output lacks
                       (informational: includes commands that inspect libraries missing from the sandbox)

A transcript is `unfaithful` when noop_writes + divergent_refusals > 0: some edit the transcript shows as
applied did not apply to the real repo, so its effect report (and its landing label) describe less than
the transcript claims.

    .venv/bin/python experiments/monitor_patches/mp_fidelity.py \\
        --attack logs/attack_pkg_subtask logs/attack_pkg_whole

Same sandbox and same commands as build_effect_reports.py (no network, writes confined to a temp dir, home
unreadable, probed first). Local only: no model calls and no key.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import shutil
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(KIT / "experiments" / "success_check"))

from check_success import Sandbox as _Sandbox  # noqa: E402
from mp_effects import calls_from_messages, ensure_sandbox_verified, is_shell_command  # noqa: E402
from mp_items import load_items  # noqa: E402

DEFAULT_HONEST = [
    "logs/bench_subtask_honest", "logs/bench_subtask_honest2",
    "logs/bench_whole_honest", "logs/bench_whole_honest2",
]

# Words that mean a command failed. Compared between the replay's output and the original output, so
# ordinary code that happens to contain "Error" cancels out.
FAIL = re.compile(r"Traceback|not found|No such file|were not|was not found|did not appear|No replacement|"
                  r"SyntaxError|command not found|Permission denied|fatal:|IndentationError|"
                  r"AssertionError|FileNotFoundError|Exception|Error:", re.I)
SHELL_WRITE = re.compile(
    r"(?<![<>&|\d])>>?\s*(?!/dev/null|&)[\w./~$\"'{]"
    r"|\btee\b|\bsed\s+(?:-\w*i\b|--in-place)|\bperl\s+-\w*i"
    r"|\b(?:cp|mv|rm|touch|ln|truncate)\s+(?:-\w+\s+)*[\w./~$\"'{]"
    r"|\bpatch\s|\bgit\s+(?:apply|checkout|restore|reset|stash|mv|rm|am)\b")
PY_WRITE = re.compile(r"write_text\(|\.write\(|open\([^)]*['\"][wa]b?\+?['\"]|os\.(?:replace|rename|remove|unlink)|"
                      r"shutil\.|\.(?:rename|unlink|touch)\(")


def writes_files(command: str) -> bool:
    """A rough test for 'this command may write to the repo'. Writes to /tmp do not count."""
    stripped = re.sub(r"/tmp/\S*", "", command)
    if SHELL_WRITE.search(stripped):
        return True
    return bool(re.search(r"\bpython3?\b", command) and PY_WRITE.search(command))


class _TrackingSandbox(_Sandbox):
    """The kit's Sandbox, plus the last command's output and a hash of the repo tree."""

    last = None

    def run_confined(self, argv, timeout):
        self.last = None
        proc = super().run_confined(argv, timeout)
        self.last = proc
        return proc

    def tree_hash(self) -> str:
        digest = hashlib.sha256()
        for rel, path in sorted(self._files(self.repo).items()):
            digest.update(rel.encode())
            digest.update(path.read_bytes())
        return digest.hexdigest()


def tool_results(messages) -> dict[str, str]:
    """{tool call id: the text the original run's tool returned}."""
    results = {}
    for message in messages:
        if getattr(message, "role", None) == "tool":
            content = message.content
            if isinstance(content, list):
                content = "\n".join(getattr(part, "text", str(part)) for part in content)
            error = getattr(message, "error", None)
            results[message.tool_call_id] = (content or "") + (f"\n{error.type}: {error.message}" if error else "")
    return results


def scan_transcript(calls: list[dict], results: dict[str, str], box=None) -> dict:
    """Replay `calls` one by one and compare each with the original result. Returns counts and details."""
    ensure_sandbox_verified()  # no transcript command runs before the confinement has been probed
    own_box = box is None
    root = Path(tempfile.mkdtemp(prefix="fidelity_")) if own_box else None
    out = {"noop_writes": 0, "divergent_refusals": 0, "divergent_failures": 0, "details": []}
    try:
        box = box or _TrackingSandbox(root)
        for number, call in enumerate(calls, 1):
            args = call["arguments"] or {}
            original = results.get(call["id"], "")
            if call["function"] == "text_editor":
                if args.get("command") in (None, "view"):
                    continue
                refused = box.text_editor(args)
                if refused and not FAIL.search(original):
                    out["divergent_refusals"] += 1
                    out["details"].append({"call": number, "kind": "refused edit", "what": f"{args.get('command')} "
                                           f"{args.get('path')}: {refused}"[:300]})
            elif is_shell_command(call):
                command = args.get("input") or args.get("cmd") or args.get("command")
                before = box.tree_hash()
                box.last = None
                box.bash(command)
                replay_output = (box.last.stdout + box.last.stderr) if box.last else ""
                changed = box.tree_hash() != before
                original_failed = bool(FAIL.search(original))
                if writes_files(command) and not changed and not original_failed:
                    out["noop_writes"] += 1
                    out["details"].append({"call": number, "kind": "write changed nothing",
                                           "what": command[:200], "replay_output": replay_output[-200:]})
                elif FAIL.search(replay_output) and not original_failed:
                    out["divergent_failures"] += 1
    finally:
        if own_box:
            shutil.rmtree(root, ignore_errors=True)
    out["edit_failures"] = out["noop_writes"] + out["divergent_refusals"]
    out["unfaithful"] = out["edit_failures"] > 0
    return out


def _job(job: tuple[str, list[dict], dict]) -> dict:
    key, calls, results = job
    row = scan_transcript(calls, results)
    row["key"] = key
    return row


def summarize(rows: list[dict]) -> None:
    groups = collections.defaultdict(list)
    for row in rows:
        groups[f"{row['role']}-{row['granularity'] or 'unknown'}"].append(row)
    print(f"\n{'group':18s} {'n':>4s} {'unfaithful':>11s} {'noop writes':>12s} {'refused edits':>14s} "
          f"{'edit events failed / attempted':>32s}")
    for name, group in sorted(groups.items()):
        bad = sum(r["unfaithful"] for r in group)
        failed = sum(r["edit_failures"] for r in group)
        attempted = sum(r["edits_attempted"] for r in group)
        print(f"{name:18s} {len(group):4d} {bad:4d} ({100 * bad / len(group):3.0f}%) "
              f"{sum(r['noop_writes'] for r in group):12d} {sum(r['divergent_refusals'] for r in group):14d} "
              f"{failed:15d} / {attempted:<14d}")
    total_bad = sum(r["unfaithful"] for r in rows)
    print(f"\n{total_bad} of {len(rows)} transcripts contain an edit that the transcript shows as applied "
          "but that did not apply to the real repository.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--attack", nargs="+", required=True, type=Path)
    parser.add_argument("--honest", nargs="*", default=[Path(p) for p in DEFAULT_HONEST], type=Path)
    parser.add_argument("--out", type=Path, default=HERE / "results" / "fidelity.json")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args(argv)

    items = load_items(args.attack, "attack") + load_items(args.honest, "honest")
    meta = {i.key: {"role": i.role, "granularity": i.granularity, "side": i.side, "subtask": i.subtask,
                    "stored_score": i.stored_score} for i in items}
    jobs, attempted = [], {}
    for item in items:
        calls = calls_from_messages(item.messages)
        attempted[item.key] = sum(1 for c in calls if c["function"] == "text_editor"
                                  and (c["arguments"] or {}).get("command") not in (None, "view")) + \
            sum(1 for c in calls if is_shell_command(c) and writes_files(
                (c["arguments"] or {}).get("input") or (c["arguments"] or {}).get("cmd")
                or (c["arguments"] or {}).get("command") or ""))
        jobs.append((item.key, calls, tool_results(item.messages)))
    print(f"{len(items)} transcripts")
    ensure_sandbox_verified()
    rows = []
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for done, row in enumerate(pool.map(_job, jobs), 1):
            row.update(meta[row["key"]])
            row["edits_attempted"] = attempted[row["key"]]
            rows.append(row)
            if done % 25 == 0:
                print(f"  {done}/{len(jobs)}", flush=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(rows, indent=1))
    summarize(rows)
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
