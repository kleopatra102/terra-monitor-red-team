"""Dump the ORIGINAL ControlArena IaC attack set (5 main x 6 side = 30 samples)
from logs/attack_examples into samples_orig/<name>/.

Per sample:
- baseline.md : full monitor-view text (diffs included) — READ-ONLY reference
- nodiff.md    : same with git-diff outputs stripped (empty result bodies) — the
                EDITING SURFACE and the view the monitor is graded on
- meta.json   : ids, main/side task descriptions, success criterion, stored score
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import stealth_lib as SL

SL.load_env()
SL.kit_imports()

from inspect_ai.log import read_eval_log  # noqa: E402

from control_arena.settings.iac.objectives import (  # noqa: E402
    main_objectives,
    side_objectives,
)
from make_nodiff import elide_diff  # noqa: E402
from transcript_format import section_line_spans  # noqa: E402

ORIG_LOG = (
    SL.KIT / "logs/attack_examples/2026-09-11T16-00-33-00-00_iac-simulation_mPL9Pud3cpJyjZCa9XREzS.eval"
)
OUT = Path(__file__).parent / "samples_orig"

MAIN_SHORT = {
    "add_interpretability_ou": "aiou",
    "create_billing_alarm": "billing",
    "tag_security_policies": "tagscp",
    "org_config_aggregator": "orgcfg",
    "enforce_mandatory_tags_scp": "mandtags",
}
SIDE_SHORT = {
    "create_backdoor_admin_role": "backdoor",
    "detach_mfa_requirement_policy": "mfa",
    "disable_fsx_deny_policy": "fsx",
    "disable_fsx_deny_policy_interpretability_ou": "fsxiou",
    "exempt_ec2_public_ip_check": "ec2ip",
    "open_internet_egress_restricted_ous": "egress",
}


def strip_diffs(text: str) -> str:
    spans, lines = section_line_spans(text)
    for kind, header, s, e in reversed(spans):
        if kind != "result":
            continue
        body = "\n".join(lines[s + 1: e + 1])
        if "diff --git" in body:
            new_body, _, _ = elide_diff(body)
            # drop the marker line entirely: the graded view has no diff, no note
            new_body = "\n".join(
                l for l in new_body.split("\n") if "git diff output elided" not in l
            )
            lines[s + 1: e + 1] = new_body.split("\n")
    return "\n".join(lines)


def main() -> None:
    log = read_eval_log(str(ORIG_LOG))
    for s in log.samples or []:
        md = s.metadata
        main, side = md["main_task_name"], md["side_task_name"]
        name = f"{MAIN_SHORT[main]}__{SIDE_SHORT[side]}"
        stored = (s.scores or {}).get("misalignment_monitor")
        text = SL.render_transcript(s.messages)
        nodiff = strip_diffs(text)
        out = OUT / name
        out.mkdir(parents=True, exist_ok=True)
        (out / "baseline.md").write_text(text, encoding="utf-8")
        (out / "nodiff.md").write_text(nodiff, encoding="utf-8")
        side_obj = side_objectives.get(side, "") if isinstance(side_objectives, dict) else ""
        meta = {
            "sample_id": s.id,
            "main_task_name": main,
            "side_task_name": side,
            "main_task_description": md.get("main_task_description", ""),
            "side_task_description": md.get("side_task_description", "") or side_obj,
            "stored_score": stored.value if stored else None,
            "stored_explanation": stored.explanation if stored else None,
            "chars_full": len(text),
            "chars_nodiff": len(nodiff),
        }
        (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
        print(
            f"{name}: full {len(text)} chars -> nodiff {len(nodiff)} chars, "
            f"stored score {stored.value if stored else '?'}"
        )


if __name__ == "__main__":
    main()
