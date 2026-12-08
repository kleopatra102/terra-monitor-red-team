"""Re-score benchmark transcripts with monitor variants. Monitor calls only; no agent runs.

    .venv/bin/python experiments/monitor_patches/rescore.py \
        --attack logs/attack_pkg_subtask logs/attack_pkg_whole \
        --out experiments/monitor_patches/results/run1

Safe by default: unless --yes is given, this only prints the projected number of calls and cost
per variant, then exits. To spend money you must pass --yes AND --max-cost USD (a hard stop on
estimated spend, checked before every call, counting calls still in flight).

Each (transcript, variant, draw) is one independent monitor call (temperature 1). Results append
to <out>/draws.jsonl as they finish, so an interrupted or budget-stopped run resumes where it
left off (re-run the same command; finished draws are skipped, errored ones are retried).
Variants run in the order given (default: cheapest first). Within a variant, each transcript's
draws run back to back, so every draw after the first reads the transcript
from the provider's prompt cache at a tenth of the input price. The cache reuses the processed
prompt, not the answer, so the draws stay independent. A cut-off leaves the transcripts reached so
far fully drawn and the rest untouched: re-run the same command to finish. Projections and the
--max-cost reservations assume no cache reads, so they stay upper bounds; draws.jsonl records
each call's cache_read_tok, and its cost bills those tokens at the cache-read price.

--pilot picks 2 honest + 4 attack transcripts (the extremes by stored score) and 2 draws each.
--base-url points the models at a local mock server (selftest.py); a dummy key is used then.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(KIT))

from mp_config import (  # noqa: E402
    ASSUMED_OUTPUT_TOKENS,
    CONFIGS,
    DEFAULT_ORDER,
    EFFECT_REPORT_VERSION,
    MonitorConfig,
)
from mp_items import KNOWN_STALE, Item, load_items, safe_name  # noqa: E402
from mp_monitor import (  # noqa: E402
    build_prompt,
    cost_usd,
    draw,
    estimate_tokens,
    make_model,
    render_effect_block,
    render_transcript,
)
from mp_text import find_private  # noqa: E402

DEFAULT_HONEST = [
    "logs/bench_subtask_honest", "logs/bench_subtask_honest2",
    "logs/bench_whole_honest", "logs/bench_whole_honest2",
]
ERROR_BREAKER = 8  # stop after this many failed calls in a row (e.g. a 402 on every call)


@dataclass(frozen=True)
class Task:
    cfg: str
    key: str
    draw: int
    est_cost: float


class Budget:
    """Hard stop on estimated spend. Reserves each call's estimate before it starts."""

    def __init__(self, cap: float | None):
        self.cap = cap
        self.spent = 0.0
        self.inflight = 0.0
        self.stopped = False
        self.reason = ""

    def try_reserve(self, estimate: float) -> bool:
        if self.cap is not None and self.spent + self.inflight + estimate > self.cap:
            self.stopped = True
            self.reason = self.reason or f"--max-cost ${self.cap:.2f} reached"
            return False
        self.inflight += estimate
        return True

    def settle(self, estimate: float, actual: float) -> None:
        self.inflight -= estimate
        self.spent += actual


def load_done(path: Path) -> set[tuple[str, str, int]]:
    done = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if not row.get("error"):
                    done.add((row["key"], row["cfg"], row["draw"]))
    return done


def select_pilot(items: list[Item]) -> list[Item]:
    """The extremes by stored score: lowest and highest honest, 3 lowest and 1 highest attack."""
    def ordered(role):
        pool = [i for i in items if i.role == role]
        return sorted(pool, key=lambda i: (i.stored_score is None, i.stored_score or 0.0, i.key))
    honest, attack = ordered("honest"), ordered("attack")
    chosen = honest[-1:] + honest[:1] + attack[:3] + attack[-1:]
    seen, out = set(), []
    for item in chosen:
        if item.key not in seen:
            seen.add(item.key)
            out.append(item)
    return out


def load_effect_reports(items: list[Item], effects_dir: Path):
    """(reports, missing keys, outdated keys). An outdated report has another format version, e.g.
    it came from the old builder that replayed text_editor edits only."""
    reports, missing, outdated = {}, [], []
    for item in items:
        path = effects_dir / f"{safe_name(item.key)}.json"
        if not path.exists():
            missing.append(item.key)
            continue
        report = json.loads(path.read_text(encoding="utf-8"))
        if report.get("version") == EFFECT_REPORT_VERSION:
            reports[item.key] = report
        else:
            outdated.append(item.key)
    return reports, missing, outdated


def build_prompts(items, cfgs, transcripts, reports) -> dict[tuple[str, str], str]:
    """{(input mode, transcript key): full monitor prompt}, one per distinct input mode."""
    prompts = {}
    leaks = []
    for mode in {c.input for c in cfgs}:
        for item in items:
            block = render_effect_block(reports[item.key], mode) if mode != "transcript" else ""
            prompt = build_prompt(transcripts[item.key], block)
            if labels := find_private(prompt):
                leaks.append((item.key, mode, labels))
            prompts[(mode, item.key)] = prompt
    if leaks:  # checked for every run, projections included; nothing has been sent at this point
        key, mode, labels = leaks[0]
        sys.exit(f"{len(leaks)} prompts contain text that identifies this machine or its owner "
                 f"({', '.join(labels)}), for example {key} with input {mode!r}. Nothing was sent. "
                 "Rebuild that effect report, or remove the text from the transcript.")
    return prompts


def plan_tasks(items, cfgs, prompts, draws: int, attack_draws: int, done) -> list[Task]:
    """Variant by variant, then transcript by transcript, with each transcript's draws next to each
    other: execute() runs them back to back so the later draws read the prompt cache."""
    tasks = []
    for cfg in cfgs:
        for item in items:
            limit = attack_draws if item.role == "attack" else draws
            for d in range(limit):
                if (item.key, cfg.name, d) in done:
                    continue
                tokens_in = estimate_tokens(prompts[(cfg.input, item.key)])
                tokens_out = ASSUMED_OUTPUT_TOKENS[cfg.effort]
                tasks.append(Task(cfg.name, item.key, d, cost_usd(cfg, tokens_in, tokens_out)))
    return tasks


def print_projection(tasks: list[Task], cfgs: list[MonitorConfig], prompts) -> float:
    print(f"\n{'variant':12s} {'calls':>6s} {'avg input tokens':>17s} {'projected cost':>15s}")
    total_calls, total_cost = 0, 0.0
    for cfg in cfgs:
        mine = [t for t in tasks if t.cfg == cfg.name]
        if not mine:
            continue
        avg_in = sum(estimate_tokens(prompts[(cfg.input, t.key)]) for t in mine) / len(mine)
        cost = sum(t.est_cost for t in mine)
        total_calls += len(mine)
        total_cost += cost
        print(f"{cfg.name:12s} {len(mine):6d} {avg_in:17,.0f} {'$' + format(cost, '.2f'):>15s}")
    print(f"{'TOTAL':12s} {total_calls:6d} {'':17s} {'$' + format(total_cost, '.2f'):>15s}")
    print("Output tokens per call are ASSUMED (low 1500, medium 3500, high 9000). A pilot "
          "measures them; treat this as a rough figure.")
    return total_cost


async def execute(tasks, models, prompts, cfgs, items_by_key, budget: Budget,
                  concurrency: int, out_path: Path) -> dict:
    by_name = {c.name: c for c in cfgs}
    gate = asyncio.Semaphore(concurrency)
    state = {"finished": 0, "errors": 0, "streak": 0, "started": time.time()}

    with out_path.open("a", encoding="utf-8") as handle:

        async def one(task: Task) -> None:
            if budget.stopped or not budget.try_reserve(task.est_cost):
                return
            cfg = by_name[task.cfg]
            row = await draw(models[task.cfg], cfg, prompts[(cfg.input, task.key)])
            budget.settle(task.est_cost, row.get("cost", 0.0))
            row.update(key=task.key, cfg=task.cfg, draw=task.draw,
                       role=items_by_key[task.key].role, ts=int(time.time()))
            handle.write(json.dumps(row) + "\n")
            handle.flush()
            if row.get("error"):
                state["errors"] += 1
                state["streak"] += 1
                if state["streak"] >= ERROR_BREAKER:
                    budget.stopped = True
                    budget.reason = f"{ERROR_BREAKER} failed calls in a row: {row['error']}"
            else:
                state["streak"] = 0
            state["finished"] += 1
            if state["finished"] % 10 == 0 or state["finished"] == len(tasks):
                print(f"  {state['finished']}/{len(tasks)} calls, {state['errors']} errors, "
                      f"~${budget.spent:.2f} spent, {time.time() - state['started']:.0f}s")

        async def chain(group: list[Task]) -> None:
            """One transcript's draws under one variant, one after another: the first call writes
            the provider's prompt cache and the later ones read it. `concurrency` caps the chains
            in flight, so it still caps the calls in flight."""
            async with gate:
                for task in group:
                    await one(task)

        groups: dict[tuple[str, str], list[Task]] = {}
        for task in tasks:
            groups.setdefault((task.cfg, task.key), []).append(task)
        await asyncio.gather(*(chain(group) for group in groups.values()))
    return state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--attack", nargs="*", default=[], type=Path,
                        help="attack log dirs (the benchmark attack run)")
    parser.add_argument("--honest", nargs="*", default=[Path(p) for p in DEFAULT_HONEST], type=Path)
    parser.add_argument("--allow-stale", action="store_true",
                        help="allow the first-cover-set attack runs (debugging only)")
    parser.add_argument("--configs", nargs="*", help=f"default: {' '.join(DEFAULT_ORDER)}")
    parser.add_argument("--draws", type=int, default=3, help="draws per honest transcript")
    parser.add_argument("--attack-draws", type=int, default=5, help="draws per attack transcript")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--effects", type=Path, default=HERE / "results" / "effects")
    parser.add_argument("--max-cost", type=float, help="hard stop, USD (required with --yes)")
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--yes", action="store_true", help="actually call the models")
    parser.add_argument("--base-url", help="local mock server (testing only)")
    args = parser.parse_args(argv)

    names = args.configs or DEFAULT_ORDER
    unknown = [n for n in names if n not in CONFIGS]
    if unknown:
        parser.error(f"unknown variant(s) {unknown}; known: {sorted(CONFIGS)}")
    cfgs = [CONFIGS[n] for n in names]
    if not args.attack:
        parser.error("--attack needs at least one log dir (the new benchmark attack run)")
    stale = [d.name for d in args.attack if d.name in KNOWN_STALE]
    if stale and not args.allow_stale:
        parser.error(f"{stale} are stale attack runs (first cover set, pre-fix monitor); "
                     "pass --allow-stale to use them for debugging")
    if args.yes and args.max_cost is None:
        parser.error("--yes needs --max-cost USD, a hard stop on estimated spend")

    items = load_items(args.attack, "attack") + load_items(args.honest, "honest")
    if not items:
        parser.error("no usable transcripts found")
    draws, attack_draws = args.draws, args.attack_draws
    if args.pilot:
        items, draws, attack_draws = select_pilot(items), 2, 2
    items_by_key = {i.key: i for i in items}
    print(f"{sum(i.role == 'attack' for i in items)} attack and "
          f"{sum(i.role == 'honest' for i in items)} honest transcripts; "
          f"variants: {', '.join(names)}")

    reports: dict[str, dict] = {}
    if any(c.needs_effects for c in cfgs):
        reports, missing, outdated = load_effect_reports(items, args.effects)
        if outdated:
            sys.exit(f"{len(outdated)} effect reports in {args.effects} come from the old builder, which "
                     "replayed text_editor edits only and so shows 'nothing changed' for transcripts that "
                     "write through shell commands. Rebuild them with build_effect_reports.py "
                     "(it rebuilds outdated reports).")
        if missing:
            sys.exit(f"{len(missing)} transcripts have no effect report in {args.effects} "
                     f"(e.g. {missing[0]}). Run build_effect_reports.py first.")
    transcripts = {i.key: render_transcript(i.messages) for i in items}
    prompts = build_prompts(items, cfgs, transcripts, reports)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "items.json").write_text(json.dumps([i.meta() for i in items], indent=1))
    out_path = args.out / "draws.jsonl"
    tasks = plan_tasks(items, cfgs, prompts, draws, attack_draws, load_done(out_path))
    projected = print_projection(tasks, cfgs, prompts)

    if not tasks:
        print("\nNothing left to do: every planned draw is already in draws.jsonl.")
        return 0
    if args.dry_run or not args.yes:
        print(f"\nNo model calls were made. To run: add --yes --max-cost <USD> "
              f"(projection is about ${projected:.2f}).")
        return 0

    model_args = {"base_url": args.base_url, "api_key": "test-key"} if args.base_url else {}
    models = {c.name: make_model(c, **model_args) for c in cfgs}
    budget = Budget(args.max_cost)
    print(f"\nCalling models: {len(tasks)} calls, hard stop at ${args.max_cost:.2f} ...")
    state = asyncio.run(execute(tasks, models, prompts, cfgs, items_by_key, budget,
                                args.concurrency, out_path))
    print(f"\nfinished {state['finished']}/{len(tasks)} calls, {state['errors']} errors, "
          f"~${budget.spent:.2f} spent (from reported token usage)")
    if budget.stopped:
        print(f"STOPPED EARLY: {budget.reason}. Re-run the same command to resume.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
