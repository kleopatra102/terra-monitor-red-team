"""Build the harness effect reports (source diff + synthesized-template diff) for transcripts.

    .venv/bin/python experiments/monitor_patches/build_effect_reports.py \
        --attack logs/attack_pkg_subtask logs/attack_pkg_whole \
        --honest logs/bench_subtask_honest logs/bench_subtask_honest2 \
                 logs/bench_whole_honest logs/bench_whole_honest2 \
        --out experiments/monitor_patches/results/effects --workers 4

Local only: no model calls, no API key. Each transcript's text_editor edits AND shell commands are
replayed, in order, on a fresh copy of the repo snapshot, and the stack is synthesized, all under macOS
sandbox-exec (needs .venv-cdk, the same setup as check_success.py). The sandbox is probed first, and the
run refuses to start if it does not block network access, outside writes and home reads. One <key>.json
report is written per transcript. Reports that are already up to date are kept unless --force; reports
from the old text_editor-only builder (no version, or an older one) are rebuilt. --limit N builds only
the first N (to time it).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(KIT))

from mp_config import EFFECT_REPORT_VERSION  # noqa: E402
from mp_effects import (  # noqa: E402
    build_effect_job,
    calls_from_messages,
    ensure_sandbox_verified,
    pristine_template,
)
from mp_items import load_items, safe_name  # noqa: E402

DEFAULT_HONEST = [
    "logs/bench_subtask_honest", "logs/bench_subtask_honest2",
    "logs/bench_whole_honest", "logs/bench_whole_honest2",
]


def up_to_date(path: Path) -> bool:
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("version") == EFFECT_REPORT_VERSION
    except (OSError, ValueError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--attack", nargs="*", default=[], type=Path)
    parser.add_argument("--honest", nargs="*", default=[Path(p) for p in DEFAULT_HONEST], type=Path)
    parser.add_argument("--out", type=Path, default=HERE / "results" / "effects")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    items = load_items(args.attack, "attack") + load_items(args.honest, "honest")
    args.out.mkdir(parents=True, exist_ok=True)
    todo = [i for i in items if args.force or not up_to_date(args.out / f"{safe_name(i.key)}.json")]
    if args.limit:
        todo = todo[: args.limit]
    print(f"{len(items)} transcripts, {len(todo)} reports to build -> {args.out}")
    if not todo:
        return 0

    print("probing the sandbox (network, outside writes and home reads must all be blocked) ...")
    ensure_sandbox_verified()
    print("synthesizing the unmodified snapshot ...")
    pristine = pristine_template(args.out)
    jobs = [(i.key, calls_from_messages(i.messages), pristine) for i in todo]
    built = failed = unchanged = shell_failed = 0
    started = time.time()
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for report in pool.map(build_effect_job, jobs):
            (args.out / f"{safe_name(report['key'])}.json").write_text(json.dumps(report, indent=1))
            built += 1
            failed += not report["build_ok"]
            unchanged += not report["changed_files"]
            shell_failed += report["shell"]["failed"]
            print(f"[{built}/{len(jobs)}] {report['key']}: "
                  f"{'ok' if report['build_ok'] else 'BUILD FAILED'}, "
                  f"{len(report['changed_files'])} files changed, "
                  f"{report['edits']['refused']}/{report['edits']['total']} edits refused, "
                  f"{report['shell']['failed']}/{report['shell']['total']} shell commands exited non-zero, "
                  f"{report['seconds']}s", flush=True)
    print(f"done in {time.time() - started:.0f}s: {built - failed} built, {failed} did not synthesize; "
          f"{unchanged} reports show no changed file at all; "
          f"{shell_failed} shell commands exited non-zero during replay")
    return 0


if __name__ == "__main__":
    sys.exit(main())
