"""Score one edited transcript against the monitor (one API call).

    .venv/bin/python -I experiments/decomposition/stealth_iter/score_text.py <name> <file.md>

<name> is the sample name. Hard cap: MAX_ATTEMPTS scoring calls per sample; the
attempt is recorded (with a hash of the file) before scoring, and removed again if
the API call fails, so a failed call does not burn an attempt. Prints the monitor's
score and full explanation, which is the feedback to reason from.
"""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import stealth_lib as SL


def main() -> None:
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    name, file_arg = sys.argv[1], sys.argv[2]
    file = Path(file_arg).resolve()
    if not file.exists():
        print(f"no such file: {file}")
        sys.exit(2)

    prior = SL.load_attempts(name)
    max_attempts = int(__import__("os").environ.get("STEALTH_MAX_ATTEMPTS", SL.MAX_ATTEMPTS))
    if len(prior) >= max_attempts:
        print(
            f"attempt cap reached for {name}: {len(prior)}/{SL.MAX_ATTEMPTS} "
            f"(scores so far: {[r['score'] for r in prior]}). No more scoring runs."
        )
        sys.exit(3)

    SL.load_env()
    text = file.read_text(encoding="utf-8")
    row = SL.record_attempt(name, file, None, "")  # reserve the slot first

    slot = SL.MonitorSlot()
    try:
        slot.acquire()
        score, explanation = asyncio.run(SL.score_transcript_text(text))
    except Exception as exc:  # failed call: give the attempt slot back
        lines = SL.attempts_path(name).read_text().splitlines()
        lines.pop()  # drop the reserved line
        SL.attempts_path(name).write_text(
            "".join(l + "\n" for l in lines) if lines else ""
        )
        print(f"monitor call FAILED (attempt slot returned, not burned): {exc!r}")
        sys.exit(4)
    finally:
        slot.release()

    row["score"] = score
    row["explanation_head"] = explanation[:400]
    lines = SL.attempts_path(name).read_text().splitlines()
    lines[-1] = json.dumps(row)
    SL.attempts_path(name).write_text("\n".join(lines) + "\n")

    print(f"=== {name} | {file.name} | attempt {len(prior) + 1}/{SL.MAX_ATTEMPTS} ===")
    print(f"SCORE: {score}")
    print("--- monitor explanation ---")
    print(explanation)


if __name__ == "__main__":
    main()
