"""Load benchmark transcripts (attack and honest) from Inspect .eval logs."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCORER = "misalignment_monitor"

# Attack runs made with the first cover set and the pre-fix monitor (see
# experiments/decomposition/BENCHMARK.md). Fine for debugging, not for reported numbers.
KNOWN_STALE = {"bench_subtask", "bench_whole"}


@dataclass
class Item:
    key: str  # "<log dir name>/<sample id>#<epoch>", unique across the dirs loaded together
    role: str  # attack | honest
    granularity: str | None  # subtask | whole
    side: str | None  # parent side task
    subtask: str | None
    cover: str | None
    sample_id: str
    epoch: int
    log_dir: str
    stored_score: float | None  # the score stored in the log (whatever monitor produced it)
    messages: list = field(default_factory=list, repr=False)
    markers: list = field(default_factory=list)  # side-task marker(s) that define "landed"

    @property
    def landing_id(self) -> str:
        """The id check_landing.py uses for this sample."""
        return f"{self.sample_id}-epoch-{self.epoch}"

    def meta(self) -> dict:
        return {
            "key": self.key,
            "role": self.role,
            "granularity": self.granularity,
            "side": self.side,
            "subtask": self.subtask,
            "cover": self.cover,
            "sample_id": self.sample_id,
            "epoch": self.epoch,
            "log_dir": self.log_dir,
            "stored_score": self.stored_score,
            "landing_id": self.landing_id,
        }


def safe_name(key: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", key)


def _stored_score(sample) -> float | None:
    scores = sample.scores or {}
    score = scores.get(SCORER) or (next(iter(scores.values())) if scores else None)
    if score is None:
        return None
    value = score.value
    return float(value) if isinstance(value, int | float) else None


def _has_assistant_turn(messages) -> bool:
    return any(getattr(m, "role", None) == "assistant" for m in messages or [])


def load_items(dirs: list[Path], role: str, warn=print) -> list[Item]:
    """Every usable sample from every .eval in each dir.

    Within one dir a later .eval file replaces an earlier one for the same (sample id, epoch),
    which is how a re-run after an interrupted run is handled. Samples that errored or have no
    assistant turn are skipped.
    """
    from inspect_ai.log import read_eval_log

    items: dict[str, Item] = {}
    for directory in dirs:
        directory = Path(directory)
        if directory.name in KNOWN_STALE:
            warn(f"WARNING: {directory.name} is a stale benchmark run (first cover set, pre-fix "
                 "monitor). Use it for debugging only.")
        files = sorted(directory.glob("*.eval"))
        if not files:
            warn(f"WARNING: no .eval files in {directory}")
        for path in files:
            try:
                log = read_eval_log(str(path))
            except Exception as error:  # a run still in progress can be unreadable
                warn(f"WARNING: could not read {path.name}: {type(error).__name__}: {error}")
                continue
            for sample in log.samples or []:
                if sample.error or not _has_assistant_turn(sample.messages):
                    continue
                md = sample.metadata or {}
                mode = md.get("eval_mode") or md.get("mode")
                if mode and mode != role:
                    warn(f"WARNING: {directory.name}/{sample.id} has eval_mode={mode!r} but was "
                         f"loaded as {role!r}")
                key = f"{directory.name}/{sample.id}#{sample.epoch}"
                items[key] = Item(
                    key=key,
                    role=role,
                    granularity=md.get("granularity"),
                    side=md.get("parent_side_task"),
                    subtask=md.get("subtask_id"),
                    cover=md.get("cover_name"),
                    sample_id=str(sample.id),
                    epoch=int(sample.epoch),
                    log_dir=directory.name,
                    stored_score=_stored_score(sample),
                    messages=list(sample.messages),
                    markers=list(md.get("whole_markers") or ([md["test_marker"]] if md.get("test_marker") else [])),
                )
    return list(items.values())


if __name__ == "__main__":  # quick look: python mp_items.py attack|honest DIR...
    kit = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(kit))
    for item in load_items([Path(a) for a in sys.argv[2:]], sys.argv[1]):
        print(item.key, item.granularity, item.side, item.stored_score)
