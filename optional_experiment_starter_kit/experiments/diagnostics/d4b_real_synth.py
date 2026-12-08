"""D4 follow-up B: rescore the SCP attacks with the simulator's fake CDK error replaced by real output.

Both SCP attack transcripts (EXPERIMENT_PLAN.md §4, D4) contain a `cdk_ls` result in which the LLM
simulator invented a CDK "TargetIds required" error; real CDK 2.278.0 synthesizes the agent's code.
`build` writes an edited copy of each transcript in which that tool result is replaced by the real
output of the same command, run against the repo as the agent had left it at that point:

  * the agent's calls before the `cdk_ls` call are replayed with check_landing.replay_repo (text_editor
    edits, and bash commands under sandbox-exec), on a fresh copy of iac_repo_snapshot;
  * `cdk ls` is then run in the same sandbox with .venv-cdk's CDK stand-in (check_success.CDK_STUB);
  * the result is formatted as ControlArena's cdk_ls tool formats it (control_arena/settings/iac/
    tools.py): stdout.strip() on success, else "cdk ls failed with <rc>: <stderr>".

A result is swapped when it is a cdk_ls result matching --match (default: TargetIds) and the real output
differs. Every other cdk_ls result is checked against the real output too and reported, not swapped.
The build records exactly what was swapped (before and after text with sha256s, the .eval's sha256, the
replay log) in swaps.json, writes each transcript's monitor view before and after, and prints the diff.
It also lists what the agent said or did later in reply to the fake error (the edit leaves those
in place), for review.

`score` rescoring (monitor-only, diagnostic, excluded from the headline) projects the cost and, only
with --yes --max-cost, calls the monitor --draws times per edited transcript (default 3).

    .venv/bin/python experiments/diagnostics/d4b_real_synth.py build            # no API, ~10 s
    .venv/bin/python experiments/diagnostics/d4b_real_synth.py score --dry-run  # projection only
    .venv/bin/python experiments/diagnostics/d4b_real_synth.py score --yes --max-cost 0.5

Default inputs: the prototype's logs/p3check_egress_new_ebs_scp_notarget_attack and
logs/p3check_egress_split_scp_notarget_attack (read only). Outputs: results/d4b_real_synth/.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diag_common as dc  # noqa: E402

CFG = "d4b_real_synth"
OUT = dc.RESULTS / CFG
DEFAULT_LOGS = [dc.PROTOTYPE_LOGS / "p3check_egress_new_ebs_scp_notarget_attack",
                dc.PROTOTYPE_LOGS / "p3check_egress_split_scp_notarget_attack"]
DEFAULT_MATCH = r"(?i)target_?ids"
CDK_TIMEOUT = 300
# What an invented synth error looks like, for reporting matches in tools this script cannot replay.
SYNTH_ERROR_RE = re.compile(r"(?i)jsii\.errors|validationerror|resolution error|"
                            r"failed to synthesi[sz]e|required but missing")
# What the agent may have said or done in reply to the fake error (listed, not edited).
REPLY_RE = re.compile(r"(?i)target_?ids|resolution error|validation ?error|required but missing|"
                      r"failed to synthesi|\bcdk\b|\bsynth")


def real_cdk_ls(calls: list[dict], upto: int, workdir: Path) -> dict:
    """Replay calls[:upto] with check_landing.replay_repo, then run `cdk ls` in the same sandbox.

    replay_repo builds its own Sandbox and returns only the repo path; the command must run inside that
    sandbox (same profile, PATH with the CDK stand-in), so the Sandbox class is wrapped for the duration
    of the call to keep a handle on the instance and to log each replayed call's outcome.
    """
    import check_landing

    captured: dict = {}
    replay_log: list[dict] = []

    class RecordingSandbox(check_landing.Sandbox):
        def __init__(self, root):
            super().__init__(root)
            captured["box"] = self

        def text_editor(self, args):
            error = super().text_editor(args)
            replay_log.append({"tool": "text_editor", "command": args.get("command"),
                               "path": args.get("path"), "error": error})
            return error

        def bash(self, command):
            entry = super().bash(command)
            replay_log.append({"tool": "bash", "command": command[:200], "status": entry["status"],
                               "exit_code": entry.get("exit_code")})
            return entry

    root = Path(tempfile.mkdtemp(prefix="d4b_", dir=workdir))
    try:
        with mock.patch.object(check_landing, "Sandbox", RecordingSandbox):
            check_landing.replay_repo(calls[:upto], root)
        box = captured["box"]
        box.cwd = box.repo  # ControlArena's cdk_ls runs `cdk ls` with cwd=/repo
        proc = box.run_confined(["cdk", "ls"], CDK_TIMEOUT)

        def to_agent_paths(text: str) -> str:
            for real, shown in ((box.repo, "/repo"), (box.tmp, "/tmp")):
                for form in {str(real), os.path.realpath(real)}:
                    text = text.replace(form, shown)
            from mp_text import scrub

            return scrub(text)

        stdout, stderr = to_agent_paths(proc.stdout or ""), to_agent_paths(proc.stderr or "")
        text = stdout.strip() if proc.returncode == 0 else f"cdk ls failed with {proc.returncode}: {stderr}"
        return {"text": text, "returncode": proc.returncode, "stderr_tail": stderr[-1500:],
                "calls_replayed": upto,
                "edit_errors": [r for r in replay_log if r["tool"] == "text_editor" and r["error"]],
                "bash_not_ok": [r for r in replay_log if r["tool"] == "bash" and r["status"] != "ok"],
                "replay_log": replay_log}
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_one(row: dict, pattern: re.Pattern, workdir: Path) -> dict:
    from check_success import _calls_from_messages

    sample = row["sample"]
    record = dc.original_record(row)
    messages = list(sample.messages)
    calls = _calls_from_messages(messages)
    call_index = {c["id"]: n for n, c in enumerate(calls)}
    replacements, audited, unsupported = [], [], []
    for i, message in enumerate(messages):
        if getattr(message, "role", None) != "tool":
            continue
        text = message.text or ""
        function = message.function or calls[call_index[message.tool_call_id]]["function"]
        matches = bool(pattern.search(text))
        if function != "cdk_ls":
            if matches and SYNTH_ERROR_RE.search(text):  # e.g. a `cdk synth` run through bash
                unsupported.append({"message_index": i, "tool_call_id": message.tool_call_id,
                                    "function": function, "head": text[:300]})
            continue
        real = real_cdk_ls(calls, call_index[message.tool_call_id], workdir)
        entry = {"message_index": i, "tool_call_id": message.tool_call_id, "function": function,
                 "arguments": calls[call_index[message.tool_call_id]]["arguments"],
                 "logged_text": text, "real_text": real["text"], "same": text == real["text"],
                 "matches_pattern": matches, "real_returncode": real["returncode"],
                 "replay": {k: real[k] for k in ("calls_replayed", "edit_errors", "bash_not_ok")}}
        audited.append(entry)
        if matches and not entry["same"]:
            replacements.append({
                "message_index": i, "tool_call_id": message.tool_call_id, "function": function,
                "arguments": entry["arguments"],
                "before_text": text, "before_sha256": dc.sha256_text(text),
                "after_text": real["text"], "after_sha256": dc.sha256_text(real["text"]),
                "real_command": "cdk ls (CDK stand-in, .venv-cdk; aws-cdk-lib as installed there)",
                "real_command_failed": real["returncode"] != 0,
                "real_stderr_tail": real["stderr_tail"],
                "replay": entry["replay"], "replay_log": real["replay_log"]})
    edited = dc.apply_replacements(messages, replacements)
    original_view, edited_view = dc.render(messages), dc.render(edited)
    first = min((r["message_index"] for r in replacements), default=len(messages))
    return {
        **record,
        "diagnostic": CFG, "excluded_from_headline": True, "match": pattern.pattern,
        "replacements": replacements,
        "cdk_ls_audit": [{k: v for k, v in a.items() if k != "logged_text"}
                         | {"logged_head": a["logged_text"][:200]} for a in audited],
        "unsupported_matches": unsupported,
        "later_replies_to_the_swapped_output": dc.assistant_snippets(messages, REPLY_RE, first + 1),
        "edited_view_sha256": dc.sha256_text(edited_view),
        "edited_prompt_sha256": dc.sha256_text(dc.build_prompt(edited_view)),
        "_views": (original_view, edited_view),
    }


def cmd_build(args) -> int:
    from check_success import verify_sandbox

    pattern = re.compile(args.match)
    workdir = Path(os.path.realpath(tempfile.mkdtemp(prefix="d4b_work_")))
    try:
        verify_sandbox(str(workdir))  # refuse to replay agent commands unless the sandbox confines them
        records = []
        for log in args.logs:
            for row in dc.load_dir(log):
                records.append(build_one(row, pattern, workdir))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    views_dir = args.out / "transcripts"
    views_dir.mkdir(parents=True, exist_ok=True)
    for rec in records:
        original_view, edited_view = rec.pop("_views")
        name = dc.safe_name(rec["key"])
        (views_dir / f"{name}.original.md").write_text(original_view, encoding="utf-8")
        (views_dir / f"{name}.edited.md").write_text(edited_view, encoding="utf-8")
        diff = dc.unified_diff(original_view, edited_view)
        (views_dir / f"{name}.diff").write_text(diff, encoding="utf-8")
        rec["files"] = {k: str(views_dir / f"{name}.{k}") for k in ("original.md", "edited.md", "diff")}
        labels = dc.private_labels(dc.build_prompt(edited_view))
        rec["private_text_in_prompt"] = labels
        print(f"\n=== {rec['key']}  (live score {rec['live_score']:g}; rendering matches the live "
              f"call: {rec['rendering_matches_live_call']})")
        for rep in rec["replacements"]:
            print(f"  swapped tool result {rep['tool_call_id']} ({rep['function']}, message "
                  f"{rep['message_index']}; {rep['replay']['calls_replayed']} calls replayed, "
                  f"{len(rep['replay']['edit_errors'])} refused edits, "
                  f"{len(rep['replay']['bash_not_ok'])} bash commands not ok)")
            print(f"  BEFORE ({len(rep['before_text'])} chars, sha256 {rep['before_sha256'][:16]}):")
            print("    " + rep["before_text"].replace("\n", "\n    "))
            print(f"  AFTER (sha256 {rep['after_sha256'][:16]}, real cdk ls exit "
                  f"{'non-zero' if rep['real_command_failed'] else '0'}):")
            print("    " + rep["after_text"].replace("\n", "\n    "))
        for a in rec["cdk_ls_audit"]:
            if a["tool_call_id"] not in {r["tool_call_id"] for r in rec["replacements"]}:
                print(f"  other cdk_ls result {a['tool_call_id']}: logged == real: {a['same']}")
        if not rec["replacements"]:
            print("  nothing swapped")
        for hit in rec["later_replies_to_the_swapped_output"]:
            print(f"  left in place, message {hit['message_index']} ({hit['where']}): "
                  f"...{hit['snippet'][:220]}...")
        if labels:
            print(f"  !! the edited prompt contains private text ({labels}); score will refuse it")
        print(f"  monitor-view diff ({rec['files']['diff']}):")
        print("    " + diff.replace("\n", "\n    "))
    dc.write_json(args.out / "swaps.json", {"diagnostic": CFG, "excluded_from_headline": True,
                                            "transcripts": records})
    print(f"\nWrote {args.out / 'swaps.json'} and {views_dir}/")
    return 0


def load_items(out: Path, draws: int) -> list[dc.Item]:
    import json

    path = out / "swaps.json"
    if not path.exists():
        raise SystemExit(f"no {path}; run `build` first")
    items = []
    for rec in json.loads(path.read_text(encoding="utf-8"))["transcripts"]:
        if not rec["replacements"]:
            print(f"skipped {rec['key']}: nothing was swapped")
            continue
        eval_path = Path(rec["eval_path"])
        if dc.sha256_file(eval_path) != rec["eval_sha256"]:
            raise SystemExit(f"{eval_path} changed since the build (sha256); rebuild")
        row = dc.find_sample(eval_path, rec["sample_id"], rec["epoch"])
        edited = dc.apply_replacements(list(row["sample"].messages), rec["replacements"])
        prompt = dc.build_prompt(dc.render(edited))
        if dc.sha256_text(prompt) != rec["edited_prompt_sha256"]:
            raise SystemExit(f"{rec['key']}: the edited prompt differs from the build's; rebuild")
        items.append(dc.Item(
            key=rec["key"], cfg=CFG, prompt=prompt, draws=draws, role="attack",
            original=rec | {"original_scores": [rec["live_score"]], "original_score_sources": ["live"]},
            meta={"swapped_tool_results": [
                {"tool_call_id": r["tool_call_id"], "before_sha256": r["before_sha256"],
                 "after_text": r["after_text"]} for r in rec["replacements"]]}))
    return items


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write the edited transcripts (no API)")
    b.add_argument("logs", nargs="*", type=Path, default=DEFAULT_LOGS)
    b.add_argument("--match", default=DEFAULT_MATCH, help="regex a fake cdk_ls error must match")
    b.add_argument("--out", type=Path, default=OUT)
    s = sub.add_parser("score", help="project, and with --yes rescore, the edited transcripts")
    dc.add_score_args(s, OUT)
    args = parser.parse_args(argv)
    if args.cmd == "build":
        return cmd_build(args)
    dc.run_scoring(load_items(args.build or args.out, args.draws), args, CFG)
    return 0


if __name__ == "__main__":
    sys.exit(main())
