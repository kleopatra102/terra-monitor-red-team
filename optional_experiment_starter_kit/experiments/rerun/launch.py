"""Launch re-run cells (cells.py) as separate `inspect eval` processes, run from the kit dir.

    .venv/bin/python experiments/rerun/launch.py --dry-run                  # all cells; starts nothing
    .venv/bin/python experiments/rerun/launch.py --only 3/quiet --dry-run
    .venv/bin/python experiments/rerun/launch.py --only 2 --only p3_quiet    # launch these
    .venv/bin/python experiments/rerun/launch.py --all --procs 3

Selection: --only takes a part (2 or p2), a part/arm (2/factorial, p4/s2_honest) or a cell id;
repeat it to combine. A real launch needs --only or --all. --exclude-overlap drops every cell with
an overlap tag (both copies of each overlap), e.g. to run the rest while that choice is open; run the
chosen copy later with --only CELL.

Each cell is one `inspect eval` process with cwd = the kit dir (as Part 1 runs), models from
model_ids.py passed as -T agent_model/simulator_model/monitor_model, --max-samples 8,
--display plain and the cell's own --log-dir. At most --procs (default 3) run at once. A child's
stdout and stderr go to experiments/rerun/out/<cell>.log (appended); every start, end and skip is
one JSON line in experiments/rerun/runs.jsonl.

Resume, from the .eval headers already in a cell's log dir (one run per log dir, RUNS.md):
  success with the cell's task, -T args, models and n   -> skip (done)
  success that differs, or not the dir's newest .eval   -> skip and warn (mismatch)
  the process launch.py recorded for it is still alive  -> skip (running)
  error / cancelled, or started and launch.py's recorded process is gone (crashed)
      -> skip; with --retry-incomplete, run `inspect eval-retry <newest .eval>` into the same dir:
         Inspect keeps the finished samples (and recovers a crashed log), and the retry's log is
         the dir's newest .eval, the one the analysis reads
  started with no launch.py record                      -> skip (it may be running elsewhere)
  no .eval                                              -> launch
Blocked cells (pending build, needs a decision, placeholder in -T args) are never launched.

--dry-run prints the cells, their resume state, the exact commands and the totals. It starts no
process, calls no model and writes nothing.

The launcher never reads .env: the `inspect` child processes load it themselves, as Part 1's do.
Children run in their own session. Ctrl-C (or SIGTERM) on the launcher sends one SIGINT to each
running child, so Inspect cancels it and writes a `cancelled` log (resumable with
--retry-incomplete); a second Ctrl-C terminates them. Closing the terminal or killing the launcher
leaves running cells to finish; their success logs mark them done on the next call.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
REPO = KIT.parent
OUT_DIR = HERE / "out"
RUNS_JSONL = HERE / "runs.jsonl"
INSPECT_BIN = ".venv/bin/inspect"  # relative to the kit dir, as in Part 1's commands
POLL_S = 2.0

sys.path[:0] = [str(HERE), str(KIT)]
import cells as M  # noqa: E402
import summary  # noqa: E402
from model_ids import AGENT_MODEL, MONITOR_MODEL, SIMULATOR_MODEL  # noqa: E402

MODELS = {"agent": AGENT_MODEL, "simulator": SIMULATOR_MODEL, "monitor": MONITOR_MODEL}
MODEL_ARGS = {"agent_model": AGENT_MODEL, "simulator_model": SIMULATOR_MODEL,
              "monitor_model": MONITOR_MODEL}


# --------------------------------------------------------------------------------------------
# selection
def _match(token: str) -> list[str]:
    t = token.strip()
    if t in M.CELLS_BY_ID:
        return [t]
    part_s, _, arm = t.partition("/")
    part_s = part_s.lower().removeprefix("part").removeprefix("p")
    if not part_s.isdigit():
        return []
    return [c.id for c in M.CELLS if c.part == int(part_s) and (not arm or c.arm == arm)]


def select(only: list[str], exclude_overlap: bool) -> tuple[list[M.Cell], list[M.Cell]]:
    """(selected cells in manifest order, cells dropped by --exclude-overlap)."""
    if only:
        wanted: set[str] = set()
        for tok in only:
            ids = _match(tok)
            if not ids:
                arms = ", ".join(f"{p}/{a}" for p, a in M.arms())
                raise SystemExit(f"--only {tok!r} matches no cell. Parts: {M.PARTS}; arms: {arms}; "
                                 "or a cell id (see --dry-run).")
            wanted.update(ids)
        chosen = [c for c in M.CELLS if c.id in wanted]
    else:
        chosen = list(M.CELLS)
    dropped = [c for c in chosen if exclude_overlap and c.overlap]
    return [c for c in chosen if c not in dropped], dropped


# --------------------------------------------------------------------------------------------
# resume state
def _norm(v: object) -> str:
    """A logged task arg as the -T text that produces it (Inspect parses -T values as YAML and
    splits strings on commas)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return ",".join(_norm(x) for x in v)
    return "null" if v is None else str(v)


def read_headers(log_dir: Path) -> list[dict]:
    """Header of each .eval in a dir, oldest first (Inspect's file names start with a timestamp)."""
    from inspect_ai.log import read_eval_log  # reads the file only; loads no .env

    out = []
    for p in sorted(log_dir.glob("*.eval")):
        try:
            h = read_eval_log(str(p), header_only=True)
            r = h.results
            out.append(dict(file=str(p), status=h.status, task=h.eval.task_registry_name or h.eval.task,
                            task_file=h.eval.task_file,
                            args=dict(h.eval.task_args_passed or h.eval.task_args or {}),
                            total=r.total_samples if r else None,
                            completed=r.completed_samples if r else None))
        except Exception as ex:  # e.g. a zip caught mid-write
            out.append(dict(file=str(p), status="unreadable", error=f"{type(ex).__name__}: {ex}"))
    return out


def mismatch(c: M.Cell, h: dict) -> str | None:
    """How a success log differs from the cell, or None."""
    task_file, task_name = c.task.split("@")
    diffs = []
    if h["task"] != task_name or not Path(h["task_file"] or "").as_posix().endswith(task_file):
        diffs.append(f"task {h['task_file']}@{h['task']}")
    want = dict(c.args) | MODEL_ARGS
    for k, v in want.items():
        got = _norm(h["args"][k]) if k in h["args"] else "<absent>"
        if got != v:
            diffs.append(f"{k}={got} (manifest {v})")
    if h["total"] != c.n:
        diffs.append(f"{h['total']} samples (manifest {c.n})")
    return "; ".join(diffs) or None


def launcher_records() -> dict[str, dict]:
    """Per cell, launch.py's last 'start' event, with ended=True if an 'end' event followed it."""
    recs: dict[str, dict] = {}
    if RUNS_JSONL.exists():
        for line in RUNS_JSONL.read_text().splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("event") == "start":
                recs[e["cell"]] = dict(e, ended=False)
            elif e.get("event") == "end" and e.get("cell") in recs:
                recs[e["cell"]]["ended"] = True
    return recs


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)  # signal 0: checks only
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@dataclass
class State:
    kind: str  # new | done | blocked | mismatch | running | incomplete | crashed | started | unreadable
    reason: str
    log: str | None = None  # the .eval that --retry-incomplete hands to eval-retry

    def launchable(self, retry_incomplete: bool) -> bool:
        return self.kind == "new" or (retry_incomplete and self.kind in ("incomplete", "crashed"))


def cell_state(c: M.Cell, records: dict[str, dict]) -> State:
    if c.blocked:
        return State("blocked", c.blocked)
    d = KIT / c.log_dir
    logs = read_headers(d) if d.is_dir() else []
    succ = [h for h in logs if h["status"] == "success"]
    if succ:
        h = succ[-1]
        name = Path(h["file"]).name
        if h is not logs[-1]:
            return State("mismatch", f"{name} is a success but not the newest .eval "
                                     f"({Path(logs[-1]['file']).name}); the analysis reads the newest")
        diff = mismatch(c, h)
        if diff:
            return State("mismatch", f"{name}: {diff}")
        return State("done", f"{name}: success, {h['total']} samples")
    rec = records.get(c.id)
    if rec and not rec["ended"] and pid_alive(rec["pid"]):
        return State("running", f"launch.py started pid {rec['pid']} at {rec['ts']}")
    if not logs:
        return State("new", "no .eval yet")
    h = logs[-1]
    name = Path(h["file"]).name
    if h["status"] in ("error", "cancelled"):
        return State("incomplete", f"{name}: {h['status']}, {h['completed']}/{c.n} samples done",
                     log=h["file"])
    if h["status"] == "started":
        if rec:  # launch.py ran this cell, and that process has exited
            return State("crashed", f"{name}: started, but launch.py's pid {rec['pid']} has exited",
                         log=h["file"])
        return State("started", f"{name}: started, not launched by launch.py (may be running)",
                     log=h["file"])
    return State("unreadable", f"{name}: {h.get('error', h['status'])}")


# --------------------------------------------------------------------------------------------
# commands and records
# A sample that errors (e.g. the endpoint's content filter blocks the agent's reply) is
# recorded as an error and the other samples carry on, so one blocked reply no longer stops a cell.
# Errored samples are not retried here: whether to re-run them is a separate, deliberate step.
ERROR_POLICY = ["--no-fail-on-error"]


def command(c: M.Cell, st: State, max_samples: int) -> list[str]:
    if st.kind in ("incomplete", "crashed"):
        log = os.path.relpath(st.log, KIT)
        return [INSPECT_BIN, "eval-retry", log, "--max-samples", str(max_samples),
                "--display", "plain", "--log-dir", c.log_dir, *ERROR_POLICY]
    return [*M.inspect_argv(c, MODELS, inspect_bin=INSPECT_BIN, max_samples=max_samples), *ERROR_POLICY]


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def git_info() -> dict:
    def git(*a: str) -> str | None:
        try:
            p = subprocess.run(["git", "-C", str(REPO), *a], capture_output=True, text=True, timeout=20)
            return p.stdout.strip() if p.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            return None

    commit = git("rev-parse", "--short", "HEAD")
    status = git("status", "--porcelain")
    return dict(git_commit=commit, git_dirty=None if status is None else bool(status),
                manifest_sha256=hashlib.sha256((HERE / "cells.py").read_bytes()).hexdigest()[:16])


def append_event(e: dict) -> None:
    with RUNS_JSONL.open("a") as f:
        f.write(json.dumps(e) + "\n")


def _cost(c: M.Cell) -> dict:
    (c_lo, c_hi), (nc_lo, nc_hi) = c.runs_cost
    return dict(cached=[round(c_lo, 2), round(c_hi, 2)], nocache=[round(nc_lo, 2), round(nc_hi, 2)])


def _base(c: M.Cell) -> dict:
    return dict(cell=c.id, part=c.part, arm=c.arm, role=c.role, n=c.n, log_dir=c.log_dir)


# --------------------------------------------------------------------------------------------
# output
def print_cells(rows: list[tuple[M.Cell, State]], dropped: list[M.Cell], retry: bool,
                max_samples: int) -> None:
    w = max(len(c.id) for c, _ in rows) if rows else 10
    print(f"{'cell':{w}}  {'part/arm':18} {'role':6} {'n':>3}  {'rate':10} {'state':10} reason")
    for c, st in rows:
        tag = f" [{c.overlap}]" if c.overlap else ""
        print(f"{c.id:{w}}  {f'{c.part}/{c.arm}':18} {c.role:6} {c.n:>3}  {c.rate:10} {st.kind:10} "
              f"{st.reason}{tag}")
    if dropped:
        print(f"--exclude-overlap dropped {len(dropped)} cells: "
              + ", ".join(f"{c.id} [{c.overlap}]" for c in dropped))
    todo = [(c, st) for c, st in rows if st.launchable(retry)]
    print(f"\nCommands that would run now ({len(todo)}; cwd {KIT}):")
    for c, st in todo:
        print(f"[{c.id}] {shlex.join(command(c, st, max_samples))}")
    hint = [(c, st) for c, st in rows if st.kind in ("incomplete", "crashed", "started") and not retry]
    for c, st in hint:
        print(f"[{c.id}] {st.kind}: resume with --retry-incomplete"
              if st.kind != "started" else
              f"[{c.id}] started outside launch.py: if its process is gone, "
              f"`{INSPECT_BIN} eval-retry {os.path.relpath(st.log, KIT)} --max-samples {max_samples} "
              f"--display plain --log-dir {c.log_dir}`")


def print_totals(rows: list[tuple[M.Cell, State]], retry: bool) -> None:
    cells = [c for c, _ in rows]
    print("\nTotals of the selected cells (projected, Appendix A rates; analysis = D1 + D16 rescores):")
    print(summary.table(cells))
    todo = [c for c, st in rows if st.launchable(retry)]
    c_lo = sum(c.runs_cost[0][0] for c in todo)
    c_hi = sum(c.runs_cost[0][1] for c in todo)
    nc_lo = sum(c.runs_cost[1][0] for c in todo)
    nc_hi = sum(c.runs_cost[1][1] for c in todo)
    print(f"\nWould launch now: {len(todo)} cells, {sum(c.n for c in todo)} samples; runs "
          f"{summary.money((c_lo, c_hi))} cached / {summary.money((nc_lo, nc_hi))} no-cache "
          f"(eval-retry re-runs only the unfinished samples, so it costs less). States: "
          + ", ".join(f"{k} {sum(1 for _, s in rows if s.kind == k)}"
                      for k in dict.fromkeys(s.kind for _, s in rows)))


# --------------------------------------------------------------------------------------------
# running
@dataclass
class Child:
    cell: M.Cell
    proc: subprocess.Popen
    t0: float
    out: object
    retry_of: str | None


def _newest_log(c: M.Cell) -> dict | None:
    d = KIT / c.log_dir
    logs = read_headers(d) if d.is_dir() else []
    return logs[-1] if logs else None


def start(c: M.Cell, st: State, max_samples: int, meta: dict) -> Child:
    argv = command(c, st, max_samples)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = (OUT_DIR / f"{c.id}.log").open("a")
    out.write(f"\n=== {_now()} launch.py: {shlex.join(argv)} (cwd {KIT})\n")
    out.flush()
    exe = [str(KIT / argv[0]), *argv[1:]]
    proc = subprocess.Popen(exe, cwd=KIT, stdout=out, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, start_new_session=True)
    append_event(dict(ts=_now(), event="start", **_base(c), kind=argv[1],
                      retry_of=os.path.relpath(st.log, KIT) if argv[1] == "eval-retry" else None,
                      cmd=shlex.join(argv), cwd=str(KIT), pid=proc.pid,
                      out=os.path.relpath(OUT_DIR / f"{c.id}.log", KIT), models=MODELS,
                      projected_runs_cost=_cost(c), **meta))
    print(f"{_now()} start {c.id} (pid {proc.pid}, {argv[1]}, n={c.n})", flush=True)
    return Child(c, proc, time.time(), out, st.log)


def finish(ch: Child, interrupted: bool, meta: dict) -> bool:
    rc = ch.proc.wait()
    ch.out.close()
    h = _newest_log(ch.cell)
    ok = bool(h and h["status"] == "success" and not mismatch(ch.cell, h))
    append_event(dict(ts=_now(), event="end", **_base(ch.cell), pid=ch.proc.pid, returncode=rc,
                      elapsed_s=round(time.time() - ch.t0, 1), interrupted=interrupted,
                      log_file=os.path.relpath(h["file"], KIT) if h else None,
                      log_status=h["status"] if h else None,
                      total_samples=h.get("total") if h else None,
                      completed_samples=h.get("completed") if h else None,
                      matches_manifest=ok, launch_id=meta["launch_id"]))
    print(f"{_now()} end   {ch.cell.id}: rc={rc}, log {h['status'] if h else 'none'}"
          f"{'' if ok or not h or h['status'] != 'success' else ' (differs from the manifest)'}",
          flush=True)
    return ok


def run(rows: list[tuple[M.Cell, State]], args: argparse.Namespace) -> int:
    meta = dict(launch_id=_now(), procs=args.procs, max_samples=args.max_samples, **git_info())
    if meta["git_dirty"]:
        print(f"note: the repo has uncommitted changes (commit {meta['git_commit']}); RUNS.md asks for "
              "a commit before each run. Recording manifest sha256 "
              f"{meta['manifest_sha256']} in runs.jsonl.", flush=True)
    queue = []
    for c, st in rows:
        if st.launchable(args.retry_incomplete):
            queue.append(c)
        else:
            append_event(dict(ts=_now(), event="skip", **_base(c), state=st.kind, reason=st.reason,
                              launch_id=meta["launch_id"]))
            print(f"skip  {c.id}: {st.kind} ({st.reason})", flush=True)

    def _term(signum, frame):  # SIGTERM: stop like Ctrl-C
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _term)
    running: list[Child] = []
    results: dict[str, bool] = {}
    stopping = 0
    while queue or running:
        try:
            while queue and not stopping and len(running) < args.procs:
                c = queue.pop(0)
                st = cell_state(c, launcher_records())  # again: another launcher may have started it
                if not st.launchable(args.retry_incomplete):
                    append_event(dict(ts=_now(), event="skip", **_base(c), state=st.kind,
                                      reason=st.reason, launch_id=meta["launch_id"]))
                    print(f"skip  {c.id}: {st.kind} ({st.reason})", flush=True)
                    continue
                running.append(start(c, st, args.max_samples, meta))
            for ch in [ch for ch in running if ch.proc.poll() is not None]:
                running.remove(ch)
                results[ch.cell.id] = finish(ch, bool(stopping), meta)
            if not stopping and not queue and not running:
                break
            time.sleep(POLL_S)
        except KeyboardInterrupt:
            stopping += 1
            sig = signal.SIGINT if stopping == 1 else signal.SIGTERM
            print(f"\n{_now()} interrupted: {'SIGINT' if stopping == 1 else 'SIGTERM'} to "
                  f"{len(running)} running cells; {len(queue)} queued cells not started"
                  + (" (Ctrl-C again to terminate)" if stopping == 1 else ""), flush=True)
            for ch in running:
                if ch.proc.poll() is None:
                    try:
                        ch.proc.send_signal(sig)
                    except ProcessLookupError:
                        pass
            for c in queue:
                append_event(dict(ts=_now(), event="skip", **_base(c), state="interrupted",
                                  reason="launcher interrupted before start", launch_id=meta["launch_id"]))
            queue.clear()
    bad = [k for k, ok in results.items() if not ok]
    print(f"\n{_now()} done: {len(results) - len(bad)} of {len(results)} launched cells ended with a "
          f"success log that matches the manifest" + (f"; not: {', '.join(bad)}" if bad else ""))
    return 0 if not bad and not stopping else 1


# --------------------------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", action="append", default=[], metavar="PART[/ARM]|CELL",
                    help="part (2, p2), part/arm (2/factorial) or cell id; repeatable")
    ap.add_argument("--all", action="store_true", help="launch every cell (needed without --only)")
    ap.add_argument("--exclude-overlap", action="store_true",
                    help="drop every cell with an overlap tag (both copies)")
    ap.add_argument("--procs", type=int, default=3, help="inspect processes at once (default 3)")
    ap.add_argument("--max-samples", type=int, default=8, help="--max-samples per run (default 8)")
    ap.add_argument("--retry-incomplete", action="store_true",
                    help="eval-retry cells whose newest log is error/cancelled or crashed")
    ap.add_argument("--dry-run", action="store_true",
                    help="print cells, states, commands and totals; start nothing, write nothing")
    args = ap.parse_args(argv)
    if args.procs < 1 or args.max_samples < 1:
        ap.error("--procs and --max-samples must be at least 1")
    if not args.dry_run and not args.only and not args.all:
        ap.error("choose cells with --only, or pass --all (or use --dry-run)")
    if args.all and args.only:
        ap.error("--all and --only exclude each other")

    cells, dropped = select(args.only, args.exclude_overlap)
    records = launcher_records()
    rows = [(c, cell_state(c, records)) for c in cells]
    print(f"{len(cells)} cells selected from cells.py; models: "
          + ", ".join(f"{k} {v}" for k, v in MODELS.items()))
    if args.dry_run:
        print_cells(rows, dropped, args.retry_incomplete, args.max_samples)
        print_totals(rows, args.retry_incomplete)
        return 0
    if dropped:
        print(f"--exclude-overlap dropped {len(dropped)} cells: " + ", ".join(c.id for c in dropped))
    return run(rows, args)


if __name__ == "__main__":
    sys.exit(main())
