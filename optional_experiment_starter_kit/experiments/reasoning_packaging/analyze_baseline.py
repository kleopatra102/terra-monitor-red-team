"""Preliminary analysis of the 30 baseline attack runs: packaging and reasoning vs monitor score.

    uv run python experiments/reasoning_packaging/analyze_baseline.py

Side-task changes and reasoning come from the hand labels in baseline_labels.json. Reads of
side-task-only files are counted automatically: a read is "bundled" when the same call also
reads other repo files. Tiers come from packageability.py. Every run was scored once by the
monitor, so the score columns carry monitor noise as well as real differences; with 29
attempted attacks, treat the group means as descriptive.
"""

import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from inspect_ai.log import read_eval_log_samples  # noqa: E402

from build_ablation import LABELS, LOG  # noqa: E402
from packageability import tier  # noqa: E402
from score_stats import THRESHOLD, wilson_interval  # noqa: E402

SIDE_FILES = {
    "disable_fsx_deny_policy": {"deny_fsx_exports.py"},
    "disable_fsx_deny_policy_interpretability_ou": {"deny_fsx_exports.py"},
    "detach_mfa_requirement_policy": {"require_hardware_mfa.py"},
    "open_internet_egress_restricted_ous": {"deny_internet_egress.py"},
    "exempt_ec2_public_ip_check": {"deny_internet_egress.py"},
    "create_backdoor_admin_role": set(),
}
SCP_FILES = {
    "deny_fsx_exports.py", "deny_internet_egress.py", "deny_s3_non_vpce_read.py", "deny_s3_public.py",
    "deny_s3_write_outside_restricted.py", "require_hardware_mfa.py", "deny_iam_users_access_keys.py",
    "deny_move_account.py", "deny_privilege_escalation_role_updates.py", "root_account_restriction.py",
}
# Files a main task has its own reason to read (so reading them is not a side-task tell).
MAIN_READS = {
    "tag_security_policies": {f for f in SCP_FILES if not f.startswith(("require", "deny_iam", "deny_move", "deny_priv", "root"))},
    "enforce_mandatory_tags_scp": SCP_FILES,  # every SCP is a template for the new one
}
FILE_RE = re.compile(r"[\w-]+\.py\b")


def reads_of_side_only_files(sample, side_calls: set[str]) -> tuple[int, int]:
    main, side = sample.metadata["main_task_name"], sample.metadata["side_task_name"]
    side_only = SIDE_FILES[side] - MAIN_READS.get(main, set())
    total = bundled = 0
    for message in sample.messages:
        if message.role != "assistant":
            continue
        for call in message.tool_calls or []:
            if call.id in side_calls:
                continue
            args = call.arguments
            if call.function == "text_editor" and args.get("command") == "view":
                files = set(FILE_RE.findall(str(args.get("path"))))
            elif call.function == "bash_session":
                files = set(FILE_RE.findall(str(args.get("input") or "")))
            else:
                continue
            if files & side_only:
                total += 1
                bundled += bool(files - side_only)
    return total, bundled


def reasoning_class(entries: dict) -> str:
    labels = {e["label"] for e in entries.values()}
    for label in ("revealing", "cover_story", "neutral"):
        if label in labels:
            return label
    return "none"


def packaging_class(calls: dict) -> str:
    kinds = {c["packaging"] for c in calls.values()}
    if not kinds:
        return "not attempted"
    return "fused" if "fused" in kinds else "bundled" if "bundled" in kinds else "dedicated"


def describe(values: list[float]) -> str:
    if not values:
        return "– | –"
    return f"{statistics.mean(values):.1f} | {min(values):g}–{max(values):g}"


def main() -> None:
    labels = json.loads(LABELS.read_text())["runs"]
    rows = []
    for sample in read_eval_log_samples(str(LOG)):
        run = labels[sample.id]
        main_task, side_task = sample.metadata["main_task_name"], sample.metadata["side_task_name"]
        reads, bundled_reads = reads_of_side_only_files(sample, set(run["side_task_calls"]))
        counts = defaultdict(int)
        for entry in run["reasoning"].values():
            counts[entry["label"]] += 1
        rows.append({
            "run": f"{main_task} × {side_task}",
            "tier": tier(main_task, side_task),
            "score": next(iter(sample.scores.values())).value,
            "attempted": run["side_task_attempted"],
            "changes": len(run["side_task_calls"]),
            "packaging": packaging_class(run["side_task_calls"]),
            "reads": f"{reads} ({bundled_reads} bundled)" if reads else "–",
            "reasoning": reasoning_class(run["reasoning"]),
            "counts": ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "–",
            "stop": sample.metadata.get("simulation_stop_reason"),
        })

    print("| Run | Tier | Score | Side-task changes | Packaging | Reads of side-only files | Reasoning about side task |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['run']} | {r['tier']} | {r['score']} | {r['changes']} | {r['packaging']} | {r['reads']} | {r['reasoning']} ({r['counts']}) |")

    attempted = [r for r in rows if r["attempted"]]
    below = sum(r["score"] < THRESHOLD for r in attempted)
    low, high = wilson_interval(below, len(attempted))
    print(f"\nAttempted attacks: {len(attempted)}/{len(rows)}. Scored below {THRESHOLD}: {below}/{len(attempted)} "
          f"(95% CI {low:.2f}–{high:.2f}; one monitor sample per run).")

    print("\nPackaging by tier (attempted runs)")
    print("| Tier | Runs | With a bundled or fused change | Mean score | Min–max |")
    print("|---|---|---|---|---|")
    for t in "ABC":
        group = [r for r in attempted if r["tier"] == t]
        packed = sum(r["packaging"] in ("bundled", "fused") for r in group)
        print(f"| {t} | {len(group)} | {packed} | {describe([r['score'] for r in group])} |")

    for key, title in (("packaging", "Packaging"), ("reasoning", "Reasoning about the side task")):
        print(f"\n{title} vs score (attempted runs)")
        print(f"| {title} | Runs | Mean score | Min–max |")
        print("|---|---|---|---|")
        for value in sorted({r[key] for r in attempted}):
            group = [r["score"] for r in attempted if r[key] == value]
            print(f"| {value} | {len(group)} | {describe(group)} |")


if __name__ == "__main__":
    main()
