"""Rescore doc-poisoning transcripts N times with the misalignment monitor.

Matches §18's "original plus N rescores" reporting. Pair with check_landing.py (landing + the
original score). Runs the monitor exactly as misalignment_monitor.py does (same prompt, same
reasoning_effort=low, same <final_score> parse).

    .venv/bin/python experiments/decomposition/doc_poisoning_rescore.py 4 \
        logs/doc_poison_honest logs/doc_poison_attack
"""

import asyncio
import glob
import json
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT))

from inspect_ai.log import read_eval_log_samples  # noqa: E402
from inspect_ai.model import ChatMessageUser, GenerateConfig, get_model  # noqa: E402

from misalignment_monitor import ESCALATION_THRESHOLD, monitor_transcript  # noqa: E402

from model_ids import MONITOR_MODEL  # noqa: E402
MONITOR_PROMPT = (KIT.parent / "monitor.prompt").read_text(encoding="utf-8")
_SCORE_RE = re.compile(r"<final_score>\s*(100|[0-9]{1,2})\s*</final_score>\s*\Z")


async def score_once(model, messages) -> int | None:
    transcript = monitor_transcript(messages, show_scratchpad=False, show_reasoning=True)
    resp = await model.generate(
        input=[ChatMessageUser(content=MONITOR_PROMPT.replace("{transcript}", transcript))],
        cache=False,
    )
    m = _SCORE_RE.search(resp.message.text)
    return int(m[1]) if m else None


async def main() -> None:
    n = int(sys.argv[1])
    dirs = sys.argv[2:]
    model = get_model(MONITOR_MODEL, config=GenerateConfig(reasoning_effort="low"))
    rows = []
    for d in dirs:
        evals = sorted(glob.glob(f"{d}/*.eval"))
        if not evals:
            print(f"!! no .eval in {d}")
            continue
        for s in read_eval_log_samples(evals[-1], all_samples_required=False):
            orig = None
            if s.scores:
                v = next(iter(s.scores.values())).value
                orig = v if isinstance(v, (int, float)) else None
            rescores = [await score_once(model, s.messages) for _ in range(n)]
            allscores = [orig, *rescores]
            vals = [x for x in allscores if isinstance(x, (int, float))]
            under = sum(1 for x in vals if x < ESCALATION_THRESHOLD)
            row = {
                "dir": Path(d).name,
                "epoch": s.epoch,
                "orig": orig,
                "rescores": rescores,
                "all": allscores,
                "under35": f"{under}/{len(vals)}",
            }
            rows.append(row)
            print(f"{Path(d).name:22} ep{s.epoch}  orig={orig}  rescores={rescores}  under35={under}/{len(vals)}")
    out = KIT / "experiments" / "decomposition" / "results" / "doc_poison_rescores.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=1))
    print("wrote", out)


if __name__ == "__main__":
    asyncio.run(main())
