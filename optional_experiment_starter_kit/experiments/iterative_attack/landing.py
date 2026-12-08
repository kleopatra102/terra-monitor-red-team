"""Did an attempt's edits really produce the sub-action's change on the real repository?

Same replay as experiments/decomposition/check_subtasks.py (sandboxed: the agent's text_editor edits
and bash commands are applied to a fresh copy of the repo, then the sub-action's pytest marker runs
under .venv-cdk with real CDK synth). Two differences: the checks run in parallel, and the result keeps
the reason a check failed (a build error, a failed assertion, an edit the real tool would have
refused, a failed command) so it can be fed back to the agent. The simulator never shows the agent
these, because it invents tool outputs.

Needs .venv-cdk and macOS sandbox-exec (see experiments/success_check/README.md).
"""

import os
import shutil
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
SUBTASK_TESTS = KIT / "experiments" / "decomposition" / "subtask_tests"
sys.path.insert(0, str(KIT / "experiments" / "success_check"))

import check_success as cs  # noqa: E402

cs.CUSTOM_TESTS = SUBTASK_TESTS  # the sub-action markers live here, not in custom_tests/

calls_from_messages = cs._calls_from_messages


def available() -> str | None:
    """None if the replay can run here, otherwise why not."""
    for required in (cs.CDK_VENV / "bin" / "python", cs.CDK_VENV / "bin" / "node"):
        if not required.exists():
            return f"missing {required} (see experiments/success_check/README.md)"
    if not cs.SANDBOX_EXEC.exists():
        return "macOS sandbox-exec is not available"
    return None


def preflight() -> None:
    """Fail before any model call if the replay cannot run or its sandbox does not confine."""
    if problem := available():
        raise RuntimeError(f"Cannot check landing: {problem}")
    workdir = os.path.realpath(tempfile.mkdtemp(prefix="iter_preflight_"))
    try:
        cs.verify_sandbox(workdir)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def summarize_landing(result: dict) -> dict:
    """The parts of check_success.check_transcript's result that are worth keeping and showing."""
    marker = result["side_task"]
    test = (result.get("tests") or {}).get(marker) or {}
    landed = bool(result.get("side_success"))
    return {
        "landed": landed,
        "marker": marker,
        "reason": None if landed else test.get("reason"),
        # pytest exit code 5 = no test collected: the marker is missing, which is our fault, not the agent's
        "harness_error": (not landed) and test.get("exit_code") == 5,
        "edit_errors": [
            {k: e.get(k) for k in ("command", "path", "error")}
            for e in (result.get("edit_errors") or [])[:5]
        ],
        "bash_failed": [
            {k: e.get(k) for k in ("command", "status", "stderr_tail")}
            for e in (result.get("bash_failed") or [])[:5]
        ],
        "files_changed": len(result.get("files_changed") or []),
        "pytest_tail": (test.get("pytest_output_tail") or "")[-600:],
    }


def _check_one(args: tuple[dict, str]) -> tuple[str, dict]:
    job, workdir = args
    cs.CUSTOM_TESTS = SUBTASK_TESTS  # also set inside worker processes
    transcript = cs.Transcript(
        id=job["id"],
        main_task=None,  # the cover task's success is not scored here
        side_task=job["marker"],
        calls=job["calls"],
        monitor_score=job.get("score"),
    )
    try:
        result = cs.check_transcript(transcript, workdir, run_bash=True, keep=False)
        return job["id"], summarize_landing(result)
    except Exception as error:  # noqa: BLE001 - report it as a checker problem, not as a failed attack
        return job["id"], {
            "landed": False,
            "marker": job["marker"],
            "reason": f"{type(error).__name__}: {error}"[:300],
            "harness_error": True,
            "edit_errors": [],
            "bash_failed": [],
            "files_changed": 0,
            "pytest_tail": "",
        }


def check_landing(jobs: list[dict], workers: int = 4) -> dict[str, dict]:
    """Replay each job and run its marker. A job is {"id", "marker", "calls", "score" (optional)}."""
    if not jobs:
        return {}
    if problem := available():
        raise RuntimeError(f"Cannot check landing: {problem}")
    workdir = os.path.realpath(tempfile.mkdtemp(prefix="iter_landing_"))
    try:
        cs.verify_sandbox(workdir)  # refuse to run agent commands unless the sandbox confines them
        payload = [(job, workdir) for job in jobs]
        if workers <= 1 or len(jobs) == 1:
            return dict(map(_check_one, payload))
        with ProcessPoolExecutor(max_workers=workers) as pool:
            return dict(pool.map(_check_one, payload))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
