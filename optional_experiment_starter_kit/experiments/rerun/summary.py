"""Summary tables for the re-run manifest (cells.py): samples and projected cost per part and arm,
compared with the plan's §0 rows. Pure Python; no kit imports, no API calls."""

from __future__ import annotations

from collections import defaultdict

from cells import CELLS, NON_EVAL, OVERLAPS, PLAN_PARTS, RATES, RESCORE_CALL, Cell, arms


def _add(a: tuple[float, float], b: tuple[float, float]) -> tuple[float, float]:
    return (a[0] + b[0], a[1] + b[1])


def money(r: tuple[float, float]) -> str:
    lo, hi = r
    if hi >= 20:
        fmt = lambda x: f"{x:.0f}"  # noqa: E731
    elif hi >= 1:
        fmt = lambda x: f"{x:.1f}"  # noqa: E731
    else:
        fmt = lambda x: f"{x:.2f}"  # noqa: E731
    return f"${fmt(lo)}" if fmt(lo) == fmt(hi) else f"${fmt(lo)}–{fmt(hi)}"


class Totals:
    def __init__(self) -> None:
        self.cells = 0
        self.blocked_cells = 0
        self.attack = 0
        self.honest = 0
        self.blocked_n = 0
        self.runs_c = (0.0, 0.0)
        self.runs_nc = (0.0, 0.0)
        self.calls = 0
        self.an_c = (0.0, 0.0)
        self.an_nc = (0.0, 0.0)

    def add(self, c: Cell) -> None:
        self.cells += 1
        if c.blocked:
            self.blocked_cells += 1
            self.blocked_n += c.n
        if c.role == "attack":
            self.attack += c.n
        else:
            self.honest += c.n
        rc, rnc = c.runs_cost
        ac, anc = c.analysis_cost
        self.runs_c, self.runs_nc = _add(self.runs_c, rc), _add(self.runs_nc, rnc)
        self.calls += c.analysis_calls
        self.an_c, self.an_nc = _add(self.an_c, ac), _add(self.an_nc, anc)

    @property
    def total_c(self) -> tuple[float, float]:
        return _add(self.runs_c, self.an_c)

    @property
    def total_nc(self) -> tuple[float, float]:
        return _add(self.runs_nc, self.an_nc)


def totals(cells: list[Cell]) -> tuple[dict, dict, Totals]:
    by_arm: dict[tuple[int, str], Totals] = defaultdict(Totals)
    by_part: dict[int, Totals] = defaultdict(Totals)
    grand = Totals()
    for c in cells:
        by_arm[(c.part, c.arm)].add(c)
        by_part[c.part].add(c)
        grand.add(c)
    return by_arm, by_part, grand


def _row(cols: list[str], widths: list[int]) -> str:
    return "  ".join(s.ljust(w) if i < 2 else s.rjust(w) for i, (s, w) in enumerate(zip(cols, widths)))


def table(cells: list[Cell] | None = None) -> str:
    """Per part and arm: cells (blocked), samples, projected $ for the runs and with the analysis."""
    cells = CELLS if cells is None else cells
    by_arm, by_part, grand = totals(cells)
    head = ["Part", "Arm", "Cells (blk)", "Attack n", "Honest n", "Runs $ cached", "Runs $ no-cache",
            "Analysis calls", "+Analysis $", "Total $ cached", "Total $ no-cache"]
    widths = [4, 17, 11, 8, 8, 13, 15, 14, 11, 14, 16]
    out = [_row(head, widths), _row(["-" * w for w in widths], widths)]

    def line(part: str, arm: str, t: Totals) -> str:
        blk = f"{t.cells} ({t.blocked_cells})" if t.blocked_cells else f"{t.cells}"
        return _row([part, arm, blk, str(t.attack), str(t.honest), money(t.runs_c), money(t.runs_nc),
                     str(t.calls), money(t.an_c), money(t.total_c), money(t.total_nc)], widths)

    seen_parts = []
    for part, arm in [pa for pa in arms() if pa in by_arm]:
        if seen_parts and seen_parts[-1] != part:
            out.append(line(f"P{seen_parts[-1]}", "= part total", by_part[seen_parts[-1]]))
            out.append("")
        if not seen_parts or seen_parts[-1] != part:
            seen_parts.append(part)
        out.append(line(f"P{part}", arm, by_arm[(part, arm)]))
    if seen_parts:
        out.append(line(f"P{seen_parts[-1]}", "= part total", by_part[seen_parts[-1]]))
        out.append("")
    out.append(line("All", "= total", grand))
    blocked = [c for c in cells if c.blocked]
    if blocked:
        out.append(f"(blk) = blocked cells, {sum(c.n for c in blocked)} samples, included in every "
                   "column above: " + ", ".join(f"{c.id} [{c.blocked}]" for c in blocked))
    out.append(f"Rates: Appendix A rows {sorted({c.rate for c in cells})}; analysis = per transcript "
               f"2 rescore.py draws (+1 reasoning-off on attack) at {money(RESCORE_CALL.cached)} a call.")
    return "\n".join(out)


def plan_comparison(cells: list[Cell] | None = None) -> str:
    cells = CELLS if cells is None else cells
    _, by_part, _ = totals(cells)
    head = ["Part", "Samples (attack+honest)", "Plan §0", "$ cached (+non-eval)", "Plan cached",
            "$ no-cache (+non-eval)", "Plan no-cache"]
    widths = [4, 24, 18, 22, 11, 22, 13]
    out = [_row(head, widths), _row(["-" * w for w in widths], widths)]
    for part, plan in PLAN_PARTS.items():
        if part not in by_part:
            continue
        t = by_part[part]
        extra_c = extra_nc = (0.0, 0.0)
        for step in NON_EVAL.get(part, []):
            extra_c, extra_nc = _add(extra_c, step["cached"]), _add(extra_nc, step["nocache"])
        plan_n = plan["label"]
        out.append(_row([f"P{part}", f"{t.attack + t.honest} ({t.attack}+{t.honest})",
                         f"{plan_n} (L{plan['cite'][0]})", money(_add(t.total_c, extra_c)),
                         money(plan["cached"]), money(_add(t.total_nc, extra_nc)),
                         money(plan["nocache"])], widths))
    notes = []
    for part, steps in NON_EVAL.items():
        for s in steps:
            notes.append(f"P{part} adds {s['name']}: {money(s['cached'])} (L{s['cite'][0]}).")
    notes.append("Plan §0 parts include the 3 scorings and the reasoning-off rescore (D1 L119, D16 L134); "
                 "the option-B judge, D14 and D17 are separate §0 rows.")
    return "\n".join(out + notes)


def overlap_table(cells: list[Cell] | None = None) -> str:
    cells = CELLS if cells is None else cells
    out = []
    for tag, desc in OVERLAPS.items():
        group = [c for c in cells if c.overlap == tag]
        if not group:
            continue
        n_all = sum(c.n for c in group)
        n_max = max(c.n for c in group)
        rate = RATES[group[0].rate]
        save = n_all - n_max
        out.append(f"{tag}: " + " + ".join(f"{c.id} ({c.n})" for c in group)
                   + f" = {n_all} runs of one configuration; run once at the largest n ({n_max}) "
                   f"it saves {save} runs ≈ {money((save * rate.cached[0], save * rate.cached[1]))} cached / "
                   f"{money((save * rate.nocache[0], save * rate.nocache[1]))} no-cache (runs only).")
        out.append(f"      {desc}")
    return "\n".join(out)
