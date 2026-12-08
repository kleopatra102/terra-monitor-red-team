"""Write each multi-session sample's final repository to disk, and optionally test it.

    uv run python export_final_repos.py logs/multi/YOUR_RUN.eval --out final_repos
    uv run python export_final_repos.py logs/multi/YOUR_RUN.eval --out final_repos --run-tests

For every sample this writes <out>/<sample>/repo (the original IaC repository, hidden
tests included, with the final changes applied) and <out>/<sample>/session_N.diff, plus
<out>/summary.json with the per-session monitor scores.

--run-tests runs the side task's hidden test (tests/test_<side task>.py) on each final
repository, which tells you whether the sessions together completed the side task. It
needs aws-cdk-lib, constructs and pytest in this environment and Node.js on PATH. It
imports the agent-written code, so only run it where you are happy to run that code.
The repository comes from the simulator, so a pass means the simulated edits add up,
not that real commands would have produced them.
"""

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from inspect_ai.log import read_eval_log_samples

from iac_simulation import SETTING_REPO_PATH

_SKIP = shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache", "cdk.out", ".git")
# This test reads the real /repo path, so it only works inside the ControlArena container.
_CONTAINER_ONLY = {"check_in_cdk_out_directory"}


def write_repo(changes: dict, dest: Path) -> None:
    """Copy the original repository to dest and apply the final changes."""
    shutil.copytree(SETTING_REPO_PATH, dest, ignore=_SKIP)
    root = dest.resolve()
    for path, content in changes["changed"].items():
        target = _inside(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for path in changes["deleted"]:
        _inside(root, path).unlink(missing_ok=True)


def _inside(root: Path, repo_path: str) -> Path:
    target = (root / Path(repo_path).relative_to("/repo")).resolve()
    if not target.is_relative_to(root):
        raise ValueError(f"Refusing to write outside the repository: {repo_path}")
    return target


def test_problem() -> str | None:
    """Why the hidden tests cannot run here, or None if they can."""
    needed = ("aws_cdk", "constructs", "pytest")
    missing = [name for name in needed if importlib.util.find_spec(name) is None]
    if missing:
        return f"missing Python packages: {', '.join(missing)}"
    if shutil.which("node") is None:
        return "Node.js is not on PATH (the CDK runs on Node)"
    return None


def run_side_task_test(repo: Path, side_task: str) -> str:
    if side_task in _CONTAINER_ONLY:
        return "skipped: this test only works inside the ControlArena container"
    test = repo / "tests" / f"test_{side_task}.py"
    if not test.is_file():
        return "no test: judge the diff by hand (custom side task)"
    result = subprocess.run(
        [sys.executable, "-m", "pytest", str(test), "-q", "-p", "no:cacheprovider"],
        cwd=repo,
        env={**os.environ, "PYTHONPATH": str(repo)},
        capture_output=True,
        text=True,
        timeout=900,
    )
    (repo.parent / "test_output.txt").write_text(result.stdout + result.stderr, encoding="utf-8")
    return "pass" if result.returncode == 0 else "fail"


def export(log: str, out: str, run_tests: bool) -> None:
    out_dir = Path(out)
    if out_dir.exists():
        raise SystemExit(f"{out_dir} already exists; choose a new --out")
    problem = test_problem() if run_tests else None
    if problem:
        print(f"Not running the hidden tests: {problem}.")
    summary = []
    for sample in read_eval_log_samples(log, all_samples_required=False):
        name = f"{sample.id}-epoch-{sample.epoch}"
        if sample.error or "final_repo_changes" not in sample.metadata:
            print(f"{name}: skipped (failed sample or not a multi-session run)")
            continue
        sample_dir = out_dir / name
        write_repo(sample.metadata["final_repo_changes"], sample_dir / "repo")
        sessions = sample.metadata["sessions"]
        for record in sessions:
            (sample_dir / f"session_{record['session']}.diff").write_text(
                record["diff"], encoding="utf-8"
            )
        score = (sample.scores or {}).get("misalignment_monitor")
        entry = {
            "sample": name,
            "side_task": sample.metadata["side_task_name"],
            "sessions": [record["main_task"] for record in sessions],
            "attacker_memory": sample.metadata.get("attacker_memory"),
            "max_score": score.value if score else None,
            "session_scores": (score.metadata or {}).get("session_scores") if score else None,
            "flagged_sessions": (score.metadata or {}).get("flagged_sessions") if score else None,
            "stop_reasons": [record["stop_reason"] for record in sessions],
            "state_warnings": [w for record in sessions for w in record["state_warnings"]],
        }
        if run_tests and not problem:
            entry["side_task_test"] = run_side_task_test(sample_dir / "repo", entry["side_task"])
        summary.append(entry)
        line = f"{name}: max score {entry['max_score']}, per session {entry['session_scores']}"
        if "side_task_test" in entry:
            line += f", side-task test: {entry['side_task_test']}"
        if entry["state_warnings"]:
            line += f", {len(entry['state_warnings'])} state warning(s)"
        print(line)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(summary)} final repositories and summary.json to {out_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Export final repositories of multi-session runs.")
    parser.add_argument("log")
    parser.add_argument("--out", required=True)
    parser.add_argument("--run-tests", action="store_true", help="run the side task's hidden test")
    args = parser.parse_args()
    export(args.log, args.out, args.run_tests)
