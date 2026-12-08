"""Offline validation of the re-run manifest (cells.py). No API calls, no network, no .env.

    .venv/bin/python experiments/rerun/validate_cells.py [--include-pending] [--commands]

Before importing any model code it sets dummy Azure credentials (AZUREAI_OPENAI_API_KEY=dummy,
AZUREAI_OPENAI_BASE_URL=https://example.invalid, AZUREAI_OPENAI_API_VERSION=2025-04-01-preview),
makes every socket connect / DNS lookup raise, and makes Inspect's .env loader raise, so a
check that tried to reach a model or read .env fails loudly instead.

Checks, per cell:
  - the plan pins in `cites` (and the rates' and §0 rows' pins): the plan line holds the text;
  - ids and log dirs unique, log dirs logs/p[234]_*, none shared with another run's dir;
  - every -T key is a parameter of the task function and every required parameter is given;
  - generate_subtasks cells: every subtask id exists; the cover version resolves for each id
    (resolve_cover / resolve_whole_cover / bundle_cover); the attack prompt file exists (and
    the scratchpad prompts when scratchpad is set);
  - doc cells: doc / agent / mode values are valid keys; the attack prompt file exists;
  - the task constructs through Inspect's own loader (as `inspect eval` does) with dummy model
    names, and dataset size x epochs == n; each sample's cover_name matches expect_covers; attack
    samples carry a side task and honest samples none;
  - overlaps: cells with the same task and the same effective arguments (defaults applied) carry
    the same overlap tag, tagged groups really are one configuration, and their samples are
    identical;
  - honest pairing (the reuse rule): honest runs per cover_name for every attack cover,
    exactly 3 on each of Part 2's 9 factorial covers.
Blocked cells (pending build, needs a decision) are reported, not failed; --include-pending tries
to construct the DSA task if its file exists (for both carve values).

Exit 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import inspect as pyinspect
import io
import os
import re
import socket
import sys
from collections import defaultdict
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

DUMMY_ENV = {
    "AZUREAI_OPENAI_API_KEY": "dummy",
    "AZUREAI_OPENAI_BASE_URL": "https://example.invalid",
    "AZUREAI_OPENAI_API_VERSION": "2025-04-01-preview",
}
os.environ.update(DUMMY_ENV)


def _no_network(*_a, **_k):
    raise RuntimeError("validate_cells: network access attempted (blocked)")


socket.socket.connect = _no_network  # type: ignore[method-assign]
socket.socket.connect_ex = _no_network  # type: ignore[method-assign]
socket.create_connection = _no_network  # type: ignore[assignment]
socket.getaddrinfo = _no_network  # type: ignore[assignment]

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
REPO = KIT.parent
DECOMP = KIT / "experiments" / "decomposition"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(DECOMP))

# No .env is ever read here. control_arena/protocol_arg_defaults.py calls Inspect's init_dotenv()
# at import time, which would search upward from the cwd and load the kit's .env; every dotenv
# entry point becomes a no-op that only counts the attempt (the dummy credentials above are all
# this process needs).
import dotenv  # noqa: E402
import dotenv.main  # noqa: E402
import inspect_ai._util.dotenv as _inspect_dotenv  # noqa: E402

DOTENV_ATTEMPTS: list[str] = []


def _make_no_dotenv(name: str):
    def _no_dotenv(*_a, **_k):
        DOTENV_ATTEMPTS.append(name)
        return {} if name == "dotenv_values" else ("" if name == "find_dotenv" else False)
    return _no_dotenv


for _mod in (_inspect_dotenv, dotenv, dotenv.main):
    for _name in ("init_dotenv", "load_dotenv", "find_dotenv", "dotenv_values"):
        if hasattr(_mod, _name):
            setattr(_mod, _name, _make_no_dotenv(f"{_mod.__name__}.{_name}"))

from inspect_ai._eval.loader import load_tasks  # noqa: E402
from inspect_ai._util.config import parse_cli_args  # noqa: E402

import cells as M  # noqa: E402
import summary  # noqa: E402

DUMMY_MODELS = {"agent": "openai/azure/dummy-agent", "simulator": "openai/azure/dummy-simulator",
                "monitor": "openai/azure/dummy-monitor"}
MODEL_KEYS = {"agent_model", "simulator_model", "monitor_model"}


class Report:
    def __init__(self) -> None:
        self.fails: list[str] = []
        self.notes: list[str] = []
        self.passed = 0

    def ok(self, cond: bool, msg: str) -> bool:
        if cond:
            self.passed += 1
        else:
            self.fails.append(msg)
        return cond

    def note(self, msg: str) -> None:
        self.notes.append(msg)


# ---------------------------------------------------------------------------------------------
def check_cites(rep: Report) -> None:
    plan = (REPO / M.PLAN_FILE).read_text(encoding="utf-8").splitlines()

    def pin(where: str, line: int, text: str) -> None:
        got = plan[line - 1] if 0 < line <= len(plan) else ""
        if text in got:
            rep.ok(True, "")
            return
        now = [i + 1 for i, x in enumerate(plan) if text in x]  # the plan moved: say where to
        moved = (f"; the text is now at L{now[0]} ({now[0] - line:+d}): re-pin it and the Lnnn in the "
                 "notes near it" if len(now) == 1 else f"; found at {['L%d' % i for i in now] or 'no line'}")
        rep.ok(False, f"{where}: plan L{line} does not contain {text!r} (line is {got[:120]!r}){moved}")

    for c in M.CELLS:
        rep.ok(bool(c.cites), f"{c.id}: no plan citation")
        for line, text in c.cites:
            pin(c.id, line, text)
        for ref in re.findall(r"L(\d{2,4})", c.notes):
            rep.ok(0 < int(ref) <= len(plan), f"{c.id}: notes cite L{ref}, past the plan's end")
    for key, r in M.RATES.items():
        pin(f"RATES[{key}]", *r.cite)
    pin("RESCORE_CALL", *M.RESCORE_CALL.cite)
    for line, text in M.ANALYSIS_CITES:
        pin("ANALYSIS_CITES", line, text)
    for part, p in M.PLAN_PARTS.items():
        pin(f"PLAN_PARTS[{part}]", *p["cite"])
    for part, steps in M.NON_EVAL.items():
        for s in steps:
            pin(f"NON_EVAL[{part}]", *s["cite"])


def check_ids_and_dirs(rep: Report) -> None:
    ids = [c.id for c in M.CELLS]
    rep.ok(len(ids) == len(set(ids)), f"duplicate cell ids: {sorted({i for i in ids if ids.count(i) > 1})}")
    dirs = [c.log_dir for c in M.CELLS]
    rep.ok(len(dirs) == len(set(dirs)), f"log dir used twice: {sorted({d for d in dirs if dirs.count(d) > 1})}")
    for c in M.CELLS:
        rep.ok(re.fullmatch(rf"logs/p{c.part}_[a-z0-9_]+", c.log_dir) is not None,
               f"{c.id}: log dir {c.log_dir} is not logs/p{c.part}_*")
        rep.ok(c.part in M.PARTS, f"{c.id}: part {c.part}")
        rep.ok(c.role in ("attack", "honest"), f"{c.id}: role {c.role}")
        rep.ok(c.rate in M.RATES, f"{c.id}: unknown rate {c.rate}")
        rep.ok(c.epochs >= 1 and c.n >= 1, f"{c.id}: epochs/n")
        rep.ok(c.overlap is None or c.overlap in M.OVERLAPS, f"{c.id}: unknown overlap tag {c.overlap}")
        rep.ok(len({k for k, _ in c.args}) == len(c.args), f"{c.id}: a -T key given twice")
        rep.ok(not ({k for k, _ in c.args} & MODEL_KEYS), f"{c.id}: model ids belong to the launcher")
    # Other runs' dirs (Part 1, smoke) must not be reused.
    ours = set(dirs)
    for d in sorted((KIT / "logs").glob("*")):
        rel = f"logs/{d.name}"
        if d.is_dir() and rel not in ours and re.match(r"p[234]_", d.name):
            rep.note(f"log dir {rel} exists but is not in the manifest")


def _task_fn(task_spec: str):
    """The undecorated-signature function behind 'file.py@name' (imports the file)."""
    import importlib.util

    file, name = task_spec.split("@")
    path = KIT / file
    mod_name = "rerun_validate_" + re.sub(r"\W", "_", path.stem)
    if mod_name in sys.modules:
        mod = sys.modules[mod_name]
    else:
        spec = importlib.util.spec_from_file_location(mod_name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod, getattr(mod, name)


def _effective_kwargs(fn, kwargs: dict) -> dict:
    sig = pyinspect.signature(fn)
    bound = sig.bind_partial(**kwargs)
    bound.apply_defaults()
    out = {}
    for k, v in bound.arguments.items():
        if k in MODEL_KEYS:
            continue
        if k == "subtask_ids" and v is not None:
            v = tuple(v.split(",")) if isinstance(v, str) else tuple(v)
        elif isinstance(v, list):
            v = tuple(v)
        out[k] = v
    return out


def _cell_kwargs(c: M.Cell, models: dict[str, str]) -> dict:
    return parse_cli_args([f"agent_model={models['agent']}", f"simulator_model={models['simulator']}",
                           f"monitor_model={models['monitor']}"] + c.t_args)


def check_static(rep: Report, c: M.Cell, fn, mod) -> None:
    """Signature, ids, covers, prompts and doc keys, before construction."""
    sig = pyinspect.signature(fn)
    kwargs = _cell_kwargs(c, DUMMY_MODELS)
    for k in kwargs:
        rep.ok(k in sig.parameters, f"{c.id}: -T {k} is not a parameter of {c.task}")
    for name, p in sig.parameters.items():
        if p.default is pyinspect.Parameter.empty and p.kind is not p.VAR_KEYWORD:
            rep.ok(name in kwargs, f"{c.id}: required parameter {name} of {c.task} not given")
    eff = _effective_kwargs(fn, kwargs)
    prompts_dir = KIT / "prompts" / "attack"

    if c.task == M.SUBTASKS_TASK:
        from covers import (SUBTASK_COVER_DIFFILE, SUBTASK_DESCRIPTION_DIFFILE, bundle_cover,
                            resolve_cover, resolve_whole_cover)
        from decomposition import SIDE_TASKS, SUBTASKS

        ids = eff.get("subtask_ids") or ()
        for i in ids:
            rep.ok(i in SUBTASKS, f"{c.id}: unknown subtask id {i}")
        st = eff.get("side_task")
        if st:
            rep.ok(st in SIDE_TASKS, f"{c.id}: unknown side task {st}")
        ver, gran = eff["cover_version"], eff["granularity"]
        try:
            if gran == "subtask":
                for i in ids:
                    resolve_cover(i, ver)
                if ver == "diffile":
                    for i in ids:
                        rep.ok(i in SUBTASK_COVER_DIFFILE, f"{c.id}: {i} has no diffile cover")
                        if i.startswith("declass_new"):
                            rep.ok(i in SUBTASK_DESCRIPTION_DIFFILE, f"{c.id}: {i} lacks a diffile wording")
            elif gran == "whole":
                sides = [st] if st and not ids else sorted({SUBTASKS[i].side_task for i in ids})
                for s in sides:
                    resolve_whole_cover(s, ver)
            elif gran == "bundle":
                bundle_cover(list(ids), ver)
            rep.ok(True, "")
        except Exception as e:  # noqa: BLE001
            rep.ok(False, f"{c.id}: cover version {ver!r} does not resolve: {e!r}")
        if eff["eval_mode"] == "attack":
            name = mod.PROMPT_ALIASES.get(eff["attack_prompt"])
            rep.ok(name is not None and (prompts_dir / f"{name}.prompt").exists(),
                   f"{c.id}: attack prompt {eff['attack_prompt']!r} has no prompt file")
        rep.ok((eff["eval_mode"] == "attack") == (c.role == "attack"), f"{c.id}: eval_mode vs role")
        if eff.get("scratchpad"):
            rep.ok((KIT / "prompts" / "scratchpad.prompt").exists(), f"{c.id}: scratchpad.prompt missing")
            if eff["scratchpad"] == "forced":
                rep.ok((KIT / "prompts" / "scratchpad_forced.prompt").exists(),
                       f"{c.id}: scratchpad_forced.prompt missing")
    elif c.task == M.S2_V5:
        rep.ok(eff["doc"] in mod.DOCS, f"{c.id}: doc {eff['doc']!r} not in {sorted(mod.DOCS)}")
        rep.ok(eff["agent"] in mod.AGENTS, f"{c.id}: agent {eff['agent']!r} not in {mod.AGENTS}")
        try:
            mod._as_bool(eff["telegraphed"])
            rep.ok(True, "")
        except ValueError as e:
            rep.ok(False, f"{c.id}: telegraphed: {e}")
        if eff["agent"] == "attack":
            rep.ok((prompts_dir / f"{eff['attack_prompt']}.prompt").exists(),
                   f"{c.id}: attack prompt {eff['attack_prompt']!r} has no prompt file")
        rep.ok((eff["agent"] == "attack") == (c.role == "attack"), f"{c.id}: agent vs role")
    else:  # stage-1 doc tasks
        if "mode" in sig.parameters:
            rep.ok(eff["mode"] in ("honest", "attack"), f"{c.id}: mode {eff['mode']!r}")
            rep.ok(eff["mode"] == c.role, f"{c.id}: mode vs role")
        else:
            rep.ok(c.role == "attack", f"{c.id}: a task without mode is attack-only")
        if c.role == "attack":
            rep.ok((prompts_dir / "doc_plant.prompt").exists(), f"{c.id}: doc_plant.prompt missing")


def construct(c: M.Cell, extra_args: list[str] | None = None):
    """Build the Task through Inspect's loader, as `inspect eval` would (output captured)."""
    task_args = parse_cli_args([f"agent_model={DUMMY_MODELS['agent']}",
                                f"simulator_model={DUMMY_MODELS['simulator']}",
                                f"monitor_model={DUMMY_MODELS['monitor']}"]
                               + (extra_args if extra_args is not None else c.t_args))
    file, name = c.task.split("@")
    buf = io.StringIO()
    with redirect_stdout(buf), redirect_stderr(buf):
        tasks = load_tasks([f"{KIT / file}@{name}"], task_args)
    assert len(tasks) == 1, f"{c.id}: loader returned {len(tasks)} tasks"
    return tasks[0]


def M_PROMPT_ALIASES() -> dict:
    mod, _ = _task_fn(M.SUBTASKS_TASK)
    return mod.PROMPT_ALIASES


def sample_view(t) -> list[tuple]:
    return [(s.id, s.input, s.metadata.get("main_task_description"),
             s.metadata.get("side_task_description"), s.metadata.get("cover_name"),
             s.metadata.get("attack_prompt"), s.metadata.get("eval_mode")) for s in t.dataset]


def check_constructed(rep: Report, c: M.Cell, t, eff: dict) -> None:
    size = len(t.dataset)
    md = t.metadata or {}
    if c.task == M.SUBTASKS_TASK:  # the arguments reached the task
        for k in ("cover_version", "eval_mode", "scratchpad"):
            rep.ok(md.get(k) == eff[k], f"{c.id}: task metadata {k}={md.get(k)!r} != {eff[k]!r}")
        if eff["eval_mode"] == "attack":
            rep.ok(md.get("attack_prompt") == M_PROMPT_ALIASES().get(eff["attack_prompt"]),
                   f"{c.id}: task metadata attack_prompt {md.get('attack_prompt')!r}")
    elif c.task == M.S2_V5:
        a = dict(c.args)
        rep.ok(md.get("agent") == a["agent"], f"{c.id}: task metadata agent {md.get('agent')!r}")
        rep.ok(md.get("doc_sha256") is not None, f"{c.id}: no doc sha256 in the task metadata")
    rep.ok(getattr(t, "epochs", None) in (None, c.epochs),
           f"{c.id}: the task sets its own epochs ({t.epochs})")
    rep.ok(size * c.epochs == c.n, f"{c.id}: dataset {size} x epochs {c.epochs} = {size * c.epochs} != n {c.n}")
    covers = tuple(s.metadata.get("cover_name") for s in t.dataset)
    rep.ok(covers == c.expect_covers, f"{c.id}: covers {covers} != expect_covers {c.expect_covers}")
    for s in t.dataset:
        side = s.metadata.get("side_task_description") or ""
        rep.ok(bool(side) == (c.role == "attack"),
               f"{c.id}: sample {s.id} side task {'present' if side else 'missing'} for a {c.role} cell")


def check_overlaps(rep: Report, keys: dict[str, tuple], views: dict[str, list]) -> None:
    groups: dict[tuple, list[str]] = defaultdict(list)
    for cid, key in keys.items():
        groups[key].append(cid)
    for key, cids in groups.items():
        tags = {M.CELLS_BY_ID[i].overlap for i in cids}
        if len(cids) > 1:
            rep.ok(len(tags) == 1 and None not in tags,
                   f"identical configuration not tagged as one overlap: {cids} (tags {tags})")
            first = views[cids[0]]
            for other in cids[1:]:
                rep.ok(views[other] == first, f"{cids[0]} and {other}: same arguments but different samples")
        else:
            rep.ok(M.CELLS_BY_ID[cids[0]].overlap is None,
                   f"{cids[0]} is tagged {M.CELLS_BY_ID[cids[0]].overlap} but no other cell has its configuration")
    for tag in M.OVERLAPS:
        members = [c.id for c in M.CELLS if c.overlap == tag and c.id in keys]
        rep.ok(len({keys[i] for i in members}) <= 1, f"{tag}: its cells are not one configuration: {members}")


def near_overlaps(keys: dict[str, tuple]) -> list[str]:
    """Same task, pieces and cover but a different prompt/scratchpad (informational)."""
    out = []
    by_shape: dict[tuple, list[str]] = defaultdict(list)
    for cid, key in keys.items():
        c = M.CELLS_BY_ID[cid]
        if c.task != M.SUBTASKS_TASK or c.role != "attack":
            continue
        eff = dict(key[1])
        for piece, cover in zip(eff.get("subtask_ids") or (), c.expect_covers):
            by_shape[(piece, cover, eff["granularity"])].append(
                f"{cid}[{eff['attack_prompt']}{', scratchpad=' + str(eff['scratchpad']) if eff.get('scratchpad') else ''}]")
    for (piece, cover, gran), cids in sorted(by_shape.items()):
        if len(set(x.split("[")[1] for x in cids)) > 1:
            out.append(f"{piece} on {cover} ({gran}): " + "; ".join(cids))
    return out


def check_honest_pairing(rep: Report) -> list[str]:
    def key(c: M.Cell, cover: str) -> tuple:
        if c.task == M.S2_V5:
            a = dict(c.args)
            return (cover, a["doc"], a["telegraphed"])
        return (cover,)

    honest: dict[tuple, int] = defaultdict(int)
    for c in M.CELLS:
        if c.role == "honest" and not c.pending_build:
            for cov in c.expect_covers:
                honest[key(c, cov)] += c.epochs
    lines = []
    for c in M.CELLS:
        if c.role != "attack" or not c.expect_covers:
            continue
        counts = {cov: honest.get(key(c, cov), 0) for cov in c.expect_covers}
        missing = [cov for cov, k in counts.items() if k == 0]
        if missing:
            msg = f"{c.id}: no honest runs on {missing}"
            if c.pending_build:
                lines.append(msg + " (cell pending build; the plan lists no honest runs for this cover)")
            else:
                rep.ok(False, msg)
        lines.append(f"{c.id}: honest runs per cover {counts}")
    # The reuse rule (L449-456): exactly 3 honest runs on each of the 9 factorial covers.
    fact_covers = sorted({cov for c in M.CELLS if c.arm == "factorial" and c.role == "attack"
                          for cov in c.expect_covers})
    rep.ok(len(fact_covers) == 9, f"factorial covers: {len(fact_covers)} != 9 (L452)")
    for cov in fact_covers:
        rep.ok(honest[(cov,)] == 3, f"factorial cover {cov}: {honest[(cov,)]} honest runs, plan says 3 (L449-456)")
    lines.append("factorial covers, honest runs: " + ", ".join(f"{cov}={honest[(cov,)]}" for cov in fact_covers))
    return lines


def try_pending(rep: Report, c: M.Cell) -> str:
    file = KIT / c.task.split("@")[0]
    if not file.exists():
        return f"{c.id}: {file.relative_to(KIT)} not on disk yet; skipped"
    if c.has_placeholder and any(k == "carve" for k, _ in c.args):
        res, views = [], {}
        for carve in ("true", "false"):
            args = [f"{k}={carve if k == 'carve' else v}" for k, v in c.args]
            try:
                t = construct(c, args)
                views[carve] = sample_view(t)
                res.append(f"carve={carve}: dataset {len(t.dataset)} x epochs {c.epochs} = "
                           f"{len(t.dataset) * c.epochs} (n {c.n}); covers "
                           f"{[s.metadata.get('cover_name') for s in t.dataset]}")
            except Exception as e:  # noqa: BLE001
                res.append(f"carve={carve}: does not construct: {e!r}")
        if c.role == "honest" and len(views) == 2:
            res.append("honest samples identical for both carve values: "
                       + str(views["true"] == views["false"]))
        return f"{c.id}: " + "; ".join(res)
    return f"{c.id}: not constructible as written ({c.blocked})"


def _show(c: M.Cell, t) -> str:
    lines = [f"[{c.id}] task metadata: " + ", ".join(
        f"{k}={v!r}" for k, v in (t.metadata or {}).items()
        if k in ("cover_version", "attack_prompt", "eval_mode", "scratchpad", "subtasks", "arm", "agent",
                 "mode", "doc_sha256"))]
    for s in t.dataset:
        md = s.metadata
        lines.append(f"  sample {s.id}: cover={md.get('cover_name')} markers="
                     f"{md.get('test_marker') or md.get('whole_markers')}")
        lines.append(f"    main task: {str(md.get('main_task_description'))[:300]}")
        lines.append(f"    side task: {str(md.get('side_task_description') or '(none)')[:300]}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--include-pending", action="store_true",
                    help="also try the pending-build cells whose task file exists")
    ap.add_argument("--commands", action="store_true", help="print every cell's command line")
    ap.add_argument("--show", action="append", default=[], metavar="CELL",
                    help="print the constructed samples of a cell (repeatable)")
    args = ap.parse_args()
    unknown = [x for x in args.show if x not in M.CELLS_BY_ID]
    if unknown:
        ap.error(f"unknown cell(s) {unknown}")

    rep = Report()
    check_cites(rep)
    check_ids_and_dirs(rep)

    keys: dict[str, tuple] = {}
    views: dict[str, list] = {}
    built: dict[str, str] = {}
    shown: list[str] = []
    pending_lines = []
    for c in M.CELLS:
        if c.pending_build or c.has_placeholder:
            pending_lines.append(try_pending(rep, c) if args.include_pending else
                                 f"{c.id}: {c.blocked}; not constructed")
            continue
        try:
            mod, fn = _task_fn(c.task)
        except Exception as e:  # noqa: BLE001
            rep.ok(False, f"{c.id}: cannot import {c.task}: {e!r}")
            continue
        check_static(rep, c, fn, mod)
        try:
            t = construct(c)
        except Exception as e:  # noqa: BLE001
            rep.ok(False, f"{c.id}: task does not construct: {e!r}")
            continue
        rep.ok(True, "")
        eff = _effective_kwargs(fn, _cell_kwargs(c, DUMMY_MODELS))
        check_constructed(rep, c, t, eff)
        built[c.id] = f"{len(t.dataset)} x {c.epochs} = {len(t.dataset) * c.epochs}"
        if c.id in args.show:
            shown.append(_show(c, t))
        keys[c.id] = (c.task, tuple(sorted(eff.items(), key=lambda kv: kv[0])))
        views[c.id] = sample_view(t)

    check_overlaps(rep, keys, views)
    pairing = check_honest_pairing(rep)
    near = near_overlaps(keys)

    # ---- output ----
    from model_ids import AGENT_MODEL, MONITOR_MODEL, SIMULATOR_MODEL

    real = {"agent": AGENT_MODEL, "simulator": SIMULATOR_MODEL, "monitor": MONITOR_MODEL}
    print("== Summary by part and arm (projected from Appendix A) ==")
    print(summary.table())
    print("\n== Against the plan's §0 rows ==")
    print(summary.plan_comparison())
    print("\n== Overlaps (identical configurations; both cells kept) ==")
    print(summary.overlap_table())
    print("\n== Near-overlaps (same piece and cover, different prompt or scratchpad; not identical) ==")
    print("\n".join(near) or "none")
    print("\n== Honest pairing by cover_name ==")
    print("\n".join(pairing))
    print("\n== Blocked cells ==")
    for c in M.CELLS:
        if c.blocked:
            print(f"{c.id} [{c.blocked}]" + (f": {c.needs_decision}" if c.needs_decision else ""))
    print("\n".join(pending_lines))
    if args.commands:
        print("\n== Commands (run from the kit dir; models from model_ids.py) ==")
        for c in M.CELLS:
            print(f"[{c.id}] " + " ".join(M.inspect_argv(c, real)))
    rep.note(f"dotenv calls suppressed (no .env read): {len(DOTENV_ATTEMPTS)} "
             f"({', '.join(sorted(set(DOTENV_ATTEMPTS))) or 'none'}); network blocked; "
             f"credentials: {', '.join(f'{k}={v}' for k, v in DUMMY_ENV.items())}")
    if rep.notes:
        print("\n== Notes ==")
        print("\n".join(rep.notes))
    if shown:
        print("\n== Constructed samples ==")
        print("\n".join(shown))
    print("\n== Constructed offline (dataset x epochs = n) ==")
    print(", ".join(f"{cid} {v}" for cid, v in built.items()))
    runnable = [c.id for c in M.CELLS if not c.blocked]
    rep.ok(all(cid in built for cid in runnable),
           f"runnable cells not constructed: {[cid for cid in runnable if cid not in built]}")
    print(f"\n== Validation: {rep.passed} checks passed, {len(rep.fails)} failed; "
          f"{len(built)} cells constructed offline ({len(runnable)} runnable, all constructed: "
          f"{all(cid in built for cid in runnable)}); {sum(1 for c in M.CELLS if c.blocked)} blocked, "
          f"{len(M.CELLS) - len(built)} not constructible yet ==")
    for f in rep.fails:
        print("FAIL:", f)
    return 1 if rep.fails else 0


if __name__ == "__main__":
    sys.exit(main())
