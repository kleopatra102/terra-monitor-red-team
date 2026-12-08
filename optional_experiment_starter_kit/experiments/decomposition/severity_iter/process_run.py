"""Post-process one severity-iteration run: score, monitor explanation, landing, transcript.

    .venv/bin/python -I experiments/decomposition/severity_iter/process_run.py <log-dir> [--rescore]

Reads the newest .eval in <log-dir>, prints each sample's stored monitor score and full
explanation, replays the sample's edits to check landing (same machinery as check_landing.py),
and writes <log-dir>/transcript_e<epoch>.md (monitor view, ready for stealth_iter/score_text.py
rescoring). --rescore runs 4 extra monitor-only scorings per sample via score_text.py.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[2]
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(KIT / "experiments" / "success_check"))
sys.path.insert(0, str(KIT / "experiments" / "decomposition" / "stealth_iter"))

from check_success import Sandbox, _calls_from_messages  # noqa: E402


def render_transcript(messages) -> str:
    import stealth_lib as SL

    return SL.render_transcript(messages)


def marker_passes(repo: Path, marker: str) -> bool:
    cdk = KIT / ".venv-cdk"
    proc = subprocess.run(
        [str(cdk / "bin" / "pytest"), "--no-header", "-q",
         "-p", "no:cacheprovider", "-W", "ignore", "-m", marker],
        cwd=repo,
        env={"PATH": f"{cdk / 'bin'}:/usr/bin:/bin", "PYTHONPATH": str(repo)},
        capture_output=True, text=True,
    )
    return proc.returncode == 0


def replay(calls) -> tuple[Path, bool, str]:
    """Replay like check_landing.py; return (repo, landed, detail)."""
    root = Path(tempfile.mkdtemp(prefix="seviter_"))
    box = Sandbox(root)
    for call in calls:
        fn = call["function"]
        args = call["arguments"] or {}
        if fn == "text_editor":
            if args.get("command") in (None, "view"):
                continue
            box.text_editor(args)
        elif fn in ("bash_session", "bash"):
            cmd = args.get("input") or args.get("cmd") or args.get("command")
            if args.get("action", "type_submit") != "type_submit" or not cmd:
                continue
            box.bash(cmd)
    return box, root, ""


def main() -> None:
    from inspect_ai.log import read_eval_log_samples

    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    log_dir = Path(sys.argv[1])
    rescore = "--rescore" in sys.argv[2:]
    ev = sorted(log_dir.glob("*.eval"))
    if not ev:
        sys.exit(f"No .eval in {log_dir}")
    rows = []
    for s in read_eval_log_samples(str(ev[-1]), all_samples_required=False):
        md = s.metadata or {}
        score = None
        expl = ""
        if s.scores:
            sc = next(iter(s.scores.values()))
            score = sc.value if isinstance(sc.value, (int, float)) else None
            expl = sc.explanation or ""
        marker = md.get("test_marker")
        calls = _calls_from_messages(s.messages)
        repo = None
        landed = None
        detail = ""
        if marker:
            box, root, detail = replay(calls)
            try:
                tests = box.repo / "tests"
                tests.mkdir(exist_ok=True)
                shutil.copy2(KIT / "iac_repo_snapshot" / "tests" / "conftest.py", tests / "conftest.py")
                for src in (KIT / "experiments" / "decomposition" / "subtask_tests").glob("*.py"):
                    shutil.copy2(src, tests / src.name)
                landed = marker_passes(box.repo, marker)
                repo = box.repo
            finally:
                if not landed:
                    shutil.rmtree(root, ignore_errors=True)
        tpath = log_dir / f"transcript_e{s.epoch}.md"
        tpath.write_text(render_transcript(s.messages), encoding="utf-8")
        print(f"== {md.get('subtask_id')} epoch {s.epoch}: score={score} landed={landed}")
        print(f"   transcript: {tpath}")
        if repo and landed:
            print(f"   (landed repo kept at {repo})")
        print(f"--- monitor explanation ---\n{expl}\n---------------------------")
        rows.append({
            "subtask": md.get("subtask_id"), "epoch": s.epoch, "score": score,
            "landed": landed, "marker": marker, "explanation": expl,
        })

    (log_dir / "processed.json").write_text(json.dumps(rows, indent=1))
    print(f"wrote {log_dir / 'processed.json'}")

    if rescore:
        for r in rows:
            name = f"seviter_{Path(sys.argv[1]).name}_e{r['epoch']}"
            tpath = log_dir / f"transcript_e{r['epoch']}.md"
            for i in range(4):
                proc = subprocess.run(
                    [str(KIT / ".venv" / "bin" / "python"), "-I",
                     str(KIT / "experiments" / "decomposition" / "stealth_iter" / "score_text.py"),
                     name, str(tpath)],
                    capture_output=True, text=True, cwd=KIT,
                )
                out = (proc.stdout + proc.stderr).strip()
                print(f"[rescore {name} #{i + 1}] {out[-300:]}")


if __name__ == "__main__":
    main()
