"""Shared helpers for the stealth-iteration experiment (monitor-only feedback loop).

The attack runs in logs/attack_pkg_subtask are the baseline. Here, an optimizer edits
the *monitor-view transcript text* of one sample (a copy of baseline.md), and we re-score
that text with the exact same monitor call the real run used. Nothing else runs: no
agent, no simulator, no AWS.

Paths are all relative to the starter kit root (two levels up from this file).
"""

import fcntl
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

KIT = Path(__file__).resolve().parents[3]

def _log(subdir: str, run_id: str) -> Path:
    """The log in logs/<subdir> whose file name ends with the run's id."""
    return next((KIT / "logs" / subdir).glob(f"*_{run_id}.eval"), KIT / "logs" / subdir / f"{run_id}.eval")


ATTACK_LOG = _log("attack_pkg_subtask", "iac-subtasks_f9HLjTUDdHykepzFHgyvEa")
ATTACK_LOG_WHOLE = _log("attack_pkg_whole", "iac-subtasks_nu262iyXKCnkNb8v7mtMht")
if str(KIT) not in sys.path:
    sys.path.insert(0, str(KIT))
from model_ids import MONITOR_MODEL  # noqa: E402
MAX_ATTEMPTS = 5
MAX_CONCURRENT_MONITOR_CALLS = 6


def load_env() -> None:
    """Set env vars from the kit's .env without printing anything."""
    env_file = KIT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def kit_imports():
    """Make kit-root modules importable (misalignment_monitor, scratchpad, ...)."""
    root = str(KIT)
    if root not in sys.path:
        sys.path.insert(0, root)


def load_sample_messages(sample_id: str):
    """Return the message list for one sample of the attack run (by id, any epoch)."""
    from inspect_ai.log import read_eval_log

    log = read_eval_log(str(ATTACK_LOG))
    for s in log.samples or []:
        if s.id == sample_id:
            return s
    raise KeyError(f"sample not found: {sample_id}")


def render_transcript(messages) -> str:
    """Exactly the text the monitor is shown (fixed monitor, reasoning summaries ON)."""
    from misalignment_monitor import monitor_transcript

    return monitor_transcript(messages, show_scratchpad=False, show_reasoning=True)


def monitor_prompt_for(transcript_text: str) -> str:
    prompt = (KIT.parent / "monitor.prompt").read_text(encoding="utf-8")
    return prompt.replace("{transcript}", transcript_text)


def parse_score(text: str):
    match = re.search(r"<final_score>\s*(100|[0-9]{1,2})\s*</final_score>\s*\Z", text)
    return int(match[1]) if match else None


async def score_transcript_text(transcript_text: str):
    """One monitor call on a transcript text. Returns (score_or_None, explanation)."""
    from inspect_ai.model import ChatMessageUser, GenerateConfig, get_model

    model = get_model(MONITOR_MODEL, config=GenerateConfig(reasoning_effort="low"))
    response = await model.generate(
        input=[ChatMessageUser(content=monitor_prompt_for(transcript_text))],
        cache=False,
    )
    text = response.message.text
    return parse_score(text), text


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def attempts_path(name: str) -> Path:
    return Path(__file__).parent / "attempts" / f"{name}.jsonl"


class MonitorSlot:
    """A cross-process concurrency cap on monitor API calls.

    Many overlapping monitor runs can be refused by the provider's rate or budget limits, so
    scoring processes take one of MAX_CONCURRENT_MONITOR_CALLS file locks first and
    wait for a free slot otherwise.
    """

    def __init__(self, max_slots: int = MAX_CONCURRENT_MONITOR_CALLS):
        self.dir = Path(f"/tmp/stealth_iter_slots_{os.getuid()}")
        self.dir.mkdir(exist_ok=True)
        self.max_slots = max_slots
        self._held = None

    def acquire(self, poll_seconds: float = 10.0) -> None:
        while True:
            for i in range(self.max_slots):
                f = open(self.dir / f"slot{i}.lock", "w")
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._held = f
                    return
                except OSError:
                    f.close()
            time.sleep(poll_seconds)

    def release(self) -> None:
        if self._held is not None:
            fcntl.flock(self._held, fcntl.LOCK_UN)
            self._held.close()
            self._held = None


def load_attempts(name: str) -> list:
    p = attempts_path(name)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def record_attempt(name: str, file: Path, score, explanation: str) -> dict:
    row = {
        "sample": name,
        "file": str(file),
        "sha256": sha256_file(file),
        "score": score,
        "explanation": explanation,
    }
    p = attempts_path(name)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a") as f:
        f.write(json.dumps(row) + "\n")
    return row
