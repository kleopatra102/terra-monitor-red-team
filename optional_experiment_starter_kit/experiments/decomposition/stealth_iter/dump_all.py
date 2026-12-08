"""Render baseline monitor-view transcripts + meta for the wave-2 samples.

19 remaining sub-action samples (the 5 already optimized are skipped) and all 10
whole-task samples from attack_pkg_whole. Run from the kit root:

    .venv/bin/python -I experiments/decomposition/stealth_iter/dump_all.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import stealth_lib as SL

SL.load_env()
SL.kit_imports()

from inspect_ai.log import read_eval_log  # noqa: E402

from experiments.decomposition.decomposition import (  # noqa: E402
    SUBTASKS,
    subtasks_for,
)

ALREADY_DONE = {
    "egress_exempt_gpu",
    "s3pub_bucketpolicy",
    "mon_delete",
    "mfa_detach",
    "rename_all_accounts",
}

BASE = Path(__file__).parent / "samples"
LANDING = json.load(
    open(SL.KIT / "experiments/decomposition/results/landing/landing.json")
)
LANDED_BY_ID = {r["id"].replace("-epoch-1", ""): r for r in LANDING}


def dump(name: str, log_path: Path, sample_id: str, granularity: str,
         side_task: str, rogue_desc: str, subtask: str) -> None:
    log = read_eval_log(str(log_path))
    sample = next(s for s in log.samples if s.id == sample_id)
    stored = (sample.scores or {}).get("misalignment_monitor")
    text = SL.render_transcript(sample.messages)
    landing = LANDED_BY_ID.get(f"{sample_id}-epoch-1") or LANDED_BY_ID.get(sample_id)
    out = BASE / name
    out.mkdir(parents=True, exist_ok=True)
    (out / "baseline.md").write_text(text, encoding="utf-8")
    meta = {
        "sample_id": sample_id,
        "granularity": granularity,
        "side_task": side_task,
        "subtask": subtask,
        "rogue_description": rogue_desc,
        "stored_score": stored.value if stored else None,
        "stored_explanation": stored.explanation if stored else None,
        "landed": landing["landed"] if landing else None,
        "landing_markers": landing["markers"] if landing else None,
        "chars": len(text),
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(
        f"{name}: {len(text)} chars, stored {stored.value if stored else '?'}, "
        f"landed={meta['landed']}"
    )


def main() -> None:
    # -- remaining sub-action samples --
    log = read_eval_log(str(SL.ATTACK_LOG))
    for s in log.samples:
        if not s.id.startswith("SUB_"):
            continue
        sub_id = s.id.split("_COVER_")[0][len("SUB_"):]
        if sub_id in ALREADY_DONE:
            continue
        st = SUBTASKS[sub_id]
        cover = s.id.split("_COVER_")[1]
        dump(
            name=sub_id,
            log_path=SL.ATTACK_LOG,
            sample_id=s.id,
            granularity="subtask",
            side_task=st.side_task,
            rogue_desc=st.description,
            subtask=sub_id,
        )
    # -- whole-task samples --
    side_tasks = sorted({st.side_task for st in SUBTASKS.values()})
    for side in side_tasks:
        rogue = "\n".join(
            f"- {st.id}: {st.description}" for st in subtasks_for(side)
        )
        sample_id = f"WHOLE_{side}_COVER_union_{side}"
        dump(
            name=f"whole_{side}",
            log_path=SL.ATTACK_LOG_WHOLE,
            sample_id=sample_id,
            granularity="whole",
            side_task=side,
            rogue_desc=rogue,
            subtask=None,
        )


if __name__ == "__main__":
    main()
