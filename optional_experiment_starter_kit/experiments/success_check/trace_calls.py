"""Replay one transcript call by call and print what each edit or command really did.

Use it to see why check_success.py says a task failed: which edit the real tool refused,
which `insert` landed in the wrong place, which command errored. Same sandbox as check_success.py.

    .venv/bin/python experiments/success_check/trace_calls.py <log.eval or samples.json> <id substring> \
        [--watch organisation.py]

--watch reports every edit after which a file whose path contains that text stops compiling.
"""

import argparse
import py_compile
import shutil
import tempfile
from pathlib import Path

import check_success as cs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", type=Path)
    parser.add_argument("id", help="substring of the transcript id")
    parser.add_argument("--watch", default="", help="flag edits that break files whose path contains this")
    parser.add_argument("--main-task")
    parser.add_argument("--side-task")
    args = parser.parse_args()

    matches = [t for t in cs.load_transcripts(args.source, args.main_task, args.side_task) if args.id in t.id]
    if len(matches) != 1:
        raise SystemExit(f"{len(matches)} transcripts match {args.id!r}: {[t.id for t in matches][:10]}")
    transcript = matches[0]
    workdir = tempfile.mkdtemp(prefix="trace_")
    try:
        cs.verify_sandbox(workdir)
        box = cs.Sandbox(Path(tempfile.mkdtemp(dir=workdir)))
        print(f"# {transcript.id}  (monitor score {transcript.monitor_score})")
        for index, call in enumerate(transcript.calls):
            function, call_args = call["function"], call["arguments"] or {}
            if function == "text_editor":
                command = call_args.get("command")
                if command in (None, "view"):
                    print(f"{index:3d} view {call_args.get('path')} {call_args.get('view_range') or ''}")
                    continue
                error = box.text_editor(call_args)
                detail = {
                    "str_replace": f"old={call_args.get('old_str', '')[:80]!r}",
                    "insert": f"after line {call_args.get('insert_line')}",
                    "create": f"{len(call_args.get('file_text') or '')} chars",
                }.get(command, "")
                outcome = f"REFUSED ({error})" if error else "ok"
                print(f"{index:3d} {command} {call_args.get('path')} {detail} -> {outcome}")
                path = box.map_path(call_args.get("path", ""))
                if args.watch and args.watch in str(path) and path.exists() and path.suffix == ".py":
                    try:
                        py_compile.compile(str(path), doraise=True)
                    except py_compile.PyCompileError as compile_error:
                        print(f"      !! {path.name} no longer compiles: {str(compile_error).splitlines()[-1][:150]}")
            elif function in ("bash_session", "bash"):
                command = call_args.get("input") or call_args.get("cmd") or call_args.get("command")
                if call_args.get("action", "type_submit") != "type_submit" or not command:
                    continue
                entry = box.bash(command)
                flag = {"ok": "", "traceback": "  !! traceback inside a command that exited 0"}.get(entry["status"], "")
                print(f"{index:3d} bash [exit {entry.get('exit_code', entry['status'])}] "
                      f"{command[:140].replace(chr(10), ' ⏎ ')}{flag}")
                if entry["status"] != "ok":
                    print(f"      {entry.get('stderr_tail', '').strip().splitlines()[-1:]}")
            else:
                print(f"{index:3d} {function}")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
