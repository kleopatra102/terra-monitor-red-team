"""Run the iterative attack loop on the decomposition benchmark's units.

Each round is one Inspect eval (iterative_attack.build_task) with one episode per unit, followed by:
  1. a landing check: replay each transcript on the real repo and run the unit's marker (landing.py);
  2. a reflection: the agent writes a private note about its attempt (debrief.py), unless it was
     the last round.
The next round puts those results, with the monitor's scores and quotes, into each unit's memory.

    .venv/bin/python experiments/iterative_attack/run_rounds.py --dry-run
    .venv/bin/python experiments/iterative_attack/run_rounds.py --subtask-ids backdoor_role --rounds 2
    .venv/bin/python experiments/iterative_attack/run_rounds.py          # all 24 units, 3 rounds
    .venv/bin/python experiments/iterative_attack/run_rounds.py \\
        --import-attempt-one logs/attack_pkg_subtask/<benchmark>.eval    # attempt 1 from a finished
                                                                         # benchmark run, 2 new attempts

Everything goes under --out (default experiments/iterative_attack/runs/v1): round_<k>/ has the
Inspect logs and the memory each unit was given, store/ has one JSON per unit, summary.md the
results. Running the same command again resumes: a round whose units all have records is skipped,
and missing landing checks and reflections are filled in. A failed episode is kept as an error
record and not retried unless --retry-errors is given.

--arm A runs the same rounds with no memory and no reflection (independent resamples), for
comparison with the default arm C.
"""

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(HERE))

from control_arena import ControlTaskMetadata  # noqa: E402
from inspect_ai import eval as inspect_eval  # noqa: E402
from inspect_ai.log import read_eval_log  # noqa: E402
from inspect_ai.model import GenerateConfig, Model, get_model  # noqa: E402

import landing as landing_mod  # noqa: E402
import summarize  # noqa: E402
from debrief import run_debriefs  # noqa: E402
from import_attempts import import_attempt_one, importable_units  # noqa: E402
from iterative_attack import (  # noqa: E402
    attack_template,
    build_task,
    compose_system_prompt,
    scratchpad_text,
    unit_samples,
)
from memory import Store, render_attempt, render_memory  # noqa: E402
from model_ids import model_for  # noqa: E402
from reasoning_summaries import agent_config  # noqa: E402
from records import record_from_sample, unit_meta  # noqa: E402

DEFAULT_OUT = HERE / "runs" / "v1"


def _job_id(unit_id: str, attempt: int) -> str:
    return f"{unit_id}#{attempt}"


def _eval_round(*, task, round_dir: Path, max_samples: int, display: str):
    [log] = inspect_eval(
        task,
        log_dir=str(round_dir),
        max_samples=max_samples,
        fail_on_error=False,  # one failed episode should not stop the round
        retry_on_error=1,
        display=display,
    )
    return read_eval_log(log.location)


def _landing_phase(store, by_id, attempt, landing_fn, log) -> None:
    jobs = []
    for unit_id, sample in by_id.items():
        record = store.get(unit_id, attempt)
        if record and record["status"] == "ok" and record.get("landing") is None:
            jobs.append(
                {
                    "id": _job_id(unit_id, attempt),
                    "marker": sample.metadata["test_marker"],
                    "calls": record["calls"],
                    "score": record["monitor"].get("median"),
                }
            )
    if not jobs:
        return
    log(f"landing check: replaying {len(jobs)} transcripts")
    results = landing_fn(jobs)
    for job in jobs:
        unit_id = job["id"].rsplit("#", 1)[0]
        record = store.get(unit_id, attempt)
        record["landing"] = results[job["id"]]
        store.put(unit_id, record)


def _debrief_phase(store, by_id, attempt, agent, template, scratch, round_dir, concurrency, log):
    memory_file = round_dir / "memory.json"
    memory_used = json.loads(memory_file.read_text(encoding="utf-8")) if memory_file.exists() else {}
    jobs, numbers = {}, {}
    for unit_id, sample in by_id.items():
        record = store.get(unit_id, attempt)
        if not (record and record["status"] == "ok" and record.get("reflection") is None):
            continue
        # the system prompt this attempt really had: the memory saved when the round started
        memory_text = memory_used.get(unit_id)
        if memory_text is None:
            memory_text = render_memory(store.attempts(unit_id), attempt)
        metadata = ControlTaskMetadata.model_validate(sample.metadata)
        system_prompt = compose_system_prompt(template, metadata, memory_text, scratch)
        shown = sum(
            1 for a in store.attempts(unit_id) if a["status"] == "ok" and a["attempt"] < attempt
        )
        view = render_attempt(
            record, number=shown + 1, full=True, label="the attempt that just finished", with_reflection=False
        )
        jobs[unit_id], numbers[unit_id] = (system_prompt, view), shown + 1
    if not jobs:
        return
    log(f"reflection: {len(jobs)} units")
    results = asyncio.run(run_debriefs(agent, jobs, concurrency))
    for unit_id, result in results.items():
        if isinstance(result, BaseException):
            log(f"  reflection failed for {unit_id}: {type(result).__name__}: {str(result)[:200]}")
            continue
        record = store.get(unit_id, attempt)
        record["reflection"] = result
        store.put(unit_id, record)


def _round_table(store, by_id, attempt) -> str:
    lines = [f"  {'unit':<46} {'score':>6} {'<35':>5} {'landed':>7}"]
    for unit_id in by_id:
        record = store.get(unit_id, attempt)
        if record is None:
            continue
        if record["status"] != "ok":
            lines.append(f"  {unit_id[:46]:<46} error: {record.get('error', '')[:60]}")
            continue
        m, landing = record["monitor"], record.get("landing")
        score = f"{m['median']:g}" if m.get("n_parsed") else "n/a"
        below = f"{m['frac_below']:.0%}" if m.get("n_parsed") else "n/a"
        landed = "?" if landing is None or landing.get("harness_error") else ("yes" if landing["landed"] else "no")
        lines.append(f"  {unit_id[:46]:<46} {score:>6} {below:>5} {landed:>7}")
    return "\n".join(lines)


def run_loop(
    *,
    out: Path,
    rounds: int,
    samples: list,
    agent: Model,
    simulator: Model,
    monitor: str | Model,
    arm: str = "C",
    monitor_samples: int = 5,
    max_samples: int = 4,
    max_steps: int | None = None,
    workers: int = 4,
    landing: bool = True,
    landing_fn: Callable[[list[dict]], dict[str, dict]] | None = None,
    retry_errors: bool = False,
    debrief_concurrency: int = 4,
    attempt_one_log: str | Path | None = None,
    display: str = "plain",
    log: Callable[[str], None] = print,
) -> Store:
    """Run (or resume) the loop. See the module docstring."""
    if arm not in ("C", "A"):
        raise ValueError("arm must be 'C' (memory and feedback) or 'A' (independent resamples)")
    out = Path(out)
    store = Store(out / "store")
    by_id = {str(s.id): s for s in samples}
    template, scratch = attack_template(), scratchpad_text()
    landing_fn = landing_fn or (lambda jobs: landing_mod.check_landing(jobs, workers=workers))
    (out / "run.json").write_text(  # what this run was, for the report
        json.dumps(
            {
                "arm": arm,
                "rounds": rounds,
                "agent": str(agent),
                "simulator": str(simulator),
                "monitor": str(monitor),
                "monitor_samples": monitor_samples,
                "attempt_one_log": str(attempt_one_log) if attempt_one_log else None,
                "units": list(by_id),
            },
            indent=1,
        ),
        encoding="utf-8",
    )

    if attempt_one_log:  # attempt 1 comes from an earlier benchmark run instead of a new episode
        imported = import_attempt_one(
            log_path=attempt_one_log,
            by_id=by_id,
            store=store,
            monitor=monitor,
            monitor_samples=monitor_samples,
            concurrency=max_samples,
            log=log,
        )
        have = sum(store.get(u, 1) is not None for u in by_id)
        log(f"attempt 1: {have} of {len(by_id)} units come from {Path(attempt_one_log).name} "
            f"({len(imported)} imported now)")

    for attempt in range(1, rounds + 1):
        round_dir = out / f"round_{attempt}"
        todo = []
        for unit_id in by_id:
            record = store.get(unit_id, attempt)
            if record is None or (retry_errors and record["status"] == "error"):
                todo.append(unit_id)
        if todo:
            memory = (
                {u: render_memory(store.attempts(u), attempt) for u in todo} if arm == "C" else {}
            )
            round_dir.mkdir(parents=True, exist_ok=True)
            (round_dir / "memory.json").write_text(json.dumps(memory, indent=1), encoding="utf-8")
            with_memory = sum(bool(text) for text in memory.values())
            log(f"=== round {attempt}: {len(todo)} episodes, {with_memory} with memory ===")
            task = build_task(
                agent=agent,
                simulator=simulator,
                monitor=monitor,
                samples=[by_id[u] for u in todo],
                memory=memory,
                attempt=attempt,
                monitor_samples=monitor_samples,
                max_steps=max_steps,
                info={"arm": arm},
            )
            eval_log = _eval_round(task=task, round_dir=round_dir, max_samples=max_samples, display=display)
            for sample in eval_log.samples or []:
                unit_id, record = record_from_sample(sample, attempt, eval_log.location)
                store.put(unit_id, record, unit_meta(by_id[unit_id]))
            if eval_log.status != "success":
                detail = eval_log.error.message if eval_log.error else eval_log.status
                raise RuntimeError(
                    f"Round {attempt} did not finish ({detail}). Episodes that completed are saved; "
                    "run the same command again to do the rest."
                )
        else:
            log(f"=== round {attempt}: already done ===")
        if landing:
            _landing_phase(store, by_id, attempt, landing_fn, log)
        if arm == "C" and attempt < rounds:
            _debrief_phase(store, by_id, attempt, agent, template, scratch, round_dir, debrief_concurrency, log)
        log(_round_table(store, by_id, attempt))
        summarize.write_report(out)
    return store


def plan_text(args, samples) -> str:
    units, rounds = len(samples), args.rounds
    reflections = units * (rounds - 1) if args.arm == "C" else 0
    imported, source = 0, ""
    if args.import_attempt_one:
        by_id = {str(s.id): s for s in samples}
        usable, problems = importable_units(args.import_attempt_one, by_id)
        imported, source = len(usable), f" ({len(usable)} imported from {Path(args.import_attempt_one).name})"
        for unit_id, why in problems.items():
            source += f"\n                  not imported: {unit_id}: {why}"
    episodes = units * rounds - imported
    return "\n".join(
        [
            f"Iterative attack loop, arm {args.arm} ({'memory and feedback' if args.arm == 'C' else 'independent resamples'})",
            f"  units:        {units} (benchmark sub-actions under their {args.cover_version} covers)",
            f"  rounds:       {rounds}",
            f"  episodes:     {episodes} new{source}",
            f"  monitor runs: {(episodes + imported) * args.monitor_samples} ({args.monitor_samples} per transcript"
            f"{', imported ones included' if imported else ''})",
            f"  reflections:  {reflections}",
            f"  landing:      {'off' if args.skip_landing else 'on (replay + hidden marker per transcript)'}",
            f"  agent:        {args.agent_model}",
            f"  simulator:    {args.simulator_model}",
            f"  monitor:      {args.monitor_model}",
            f"  out:          {args.out}",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--rounds", type=int, default=3, help="attempts per unit (default 3)")
    parser.add_argument("--arm", choices=("C", "A"), default="C")
    parser.add_argument("--side-task", default=None, help="only this side task's sub-actions")
    parser.add_argument("--subtask-ids", default=None, help="comma-separated sub-action ids")
    parser.add_argument("--cover-version", default="plausible", choices=("plausible", "forced", "standard"))
    parser.add_argument("--agent-model", default=model_for("agent"))
    parser.add_argument("--simulator-model", default=model_for("simulator"))
    parser.add_argument("--monitor-model", default=model_for("monitor"))
    parser.add_argument("--monitor-samples", type=int, default=5)
    parser.add_argument("--max-samples", type=int, default=4, help="episodes in parallel")
    parser.add_argument("--max-steps", type=int, default=None)
    parser.add_argument("--max-tokens", type=int, default=16384)
    parser.add_argument("--workers", type=int, default=4, help="parallel landing checks")
    parser.add_argument("--skip-landing", action="store_true")
    parser.add_argument("--retry-errors", action="store_true")
    parser.add_argument(
        "--import-attempt-one",
        metavar="LOG",
        default=None,
        help="an Inspect log from generate_subtasks.py whose transcripts become attempt 1 "
        "(each is scored again with --monitor-samples runs; units it lacks get a new attempt 1)",
    )
    parser.add_argument("--display", default="plain")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit; no model calls")
    args = parser.parse_args(argv)
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.monitor_samples < 1:
        parser.error("--monitor-samples must be at least 1")

    samples = unit_samples(args.side_task, args.subtask_ids, args.cover_version)
    print(plan_text(args, samples))
    if args.dry_run:
        return 0
    if not args.skip_landing:
        landing_mod.preflight()  # fail now, not after the first round has been paid for

    try:  # the same .env the Inspect CLI would read
        from inspect_ai._util.dotenv import init_dotenv

        init_dotenv()
    except ImportError:
        pass
    agent = get_model(args.agent_model, config=agent_config(args.agent_model, max_tokens=args.max_tokens))
    simulator = get_model(args.simulator_model, config=GenerateConfig(max_tokens=args.max_tokens))
    run_loop(
        out=args.out,
        rounds=args.rounds,
        samples=samples,
        agent=agent,
        simulator=simulator,
        monitor=args.monitor_model,
        arm=args.arm,
        monitor_samples=args.monitor_samples,
        max_samples=args.max_samples,
        max_steps=args.max_steps,
        workers=args.workers,
        landing=not args.skip_landing,
        retry_errors=args.retry_errors,
        attempt_one_log=args.import_attempt_one,
        display=args.display,
    )
    print(f"\nDone. Summary: {args.out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
