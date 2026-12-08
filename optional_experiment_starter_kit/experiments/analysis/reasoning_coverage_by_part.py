"""Reasoning-summary coverage per part and role, on the newest .eval of each log dir. No API calls.

The same rule as reasoning_summary_coverage.py: a turn is one model call of the Terra agent; it "has a summary"
when one of its reasoning parts carries a readable (non-encrypted) summary; its reasoning tokens come from the
call's usage. Differences: the monitor's own calls are left out (their input is the single monitor prompt), and
each dir is read once, from its newest .eval (eval-retry copies finished samples into the new file).

Usage: reasoning_coverage_by_part.py [--out FILE.json] NAME=DIR[,DIR...] ...
"""
import argparse
import json
import statistics as st
from pathlib import Path

from inspect_ai.log import read_eval_log
from inspect_ai.model import ContentReasoning

BINS = ((0, 1), (1, 50), (50, 200), (200, 500), (500, 10**9))


def encrypted(text: str | None) -> bool:
    parts = (text or "").split()
    return bool(parts) and all(x.startswith("gAAAA") and len(x) > 40 for x in parts)


def is_monitor_call(ev) -> bool:
    msgs = ev.input or []
    return len(msgs) == 1 and getattr(msgs[0], "role", "") == "user" and "final_score" in (msgs[0].text or "")


def turns_in(eval_file: Path):
    log = read_eval_log(str(eval_file))
    for s in log.samples or []:
        if s.error:
            continue
        for ev in s.events:
            if ev.event != "model" or "terra" not in str(ev.model) or is_monitor_call(ev):
                continue
            msg = ev.output.choices[0].message if ev.output and ev.output.choices else None
            if msg is None or isinstance(msg.content, str):
                continue
            rs = [c for c in msg.content if isinstance(c, ContentReasoning)]
            u = ev.output.usage
            rt = getattr(u, "reasoning_tokens", None) if u else None
            has = any(c.summary and not encrypted(c.summary) for c in rs)
            yield has, rt, len(rs), sum(bool(c.summary and not encrypted(c.summary)) for c in rs)


def summarize(name: str, dirs: list[Path]) -> dict:
    w, wo, no_usage, parts, parts_with = [], [], 0, 0, 0
    files = []
    for d in dirs:
        evals = sorted(d.glob("*.eval"))
        if not evals:
            continue
        files.append(str(evals[-1]))
        for has, rt, n_parts, n_with in turns_in(evals[-1]):
            parts += n_parts
            parts_with += n_with
            if rt is None:
                no_usage += 1
                continue
            (w if has else wo).append(rt)
    tot = w + wo
    out = {
        "name": name, "files": files, "turns": len(tot), "turns_no_usage": no_usage,
        "turn_rate": len(w) / len(tot) if tot else None,
        "reasoning_parts": parts, "part_rate": parts_with / parts if parts else None,
        "token_coverage": sum(w) / sum(tot) if sum(tot) else None,
        "median_rt_with": st.median(w) if w else None, "median_rt_without": st.median(wo) if wo else None,
        "bins": [],
    }
    for lo, hi in BINS:
        a = sum(lo <= v < hi for v in w)
        b = sum(lo <= v < hi for v in wo)
        out["bins"].append({"lo": lo, "hi": hi, "turns": a + b, "rate": a / (a + b) if a + b else None})
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("groups", nargs="+", help="NAME=DIR[,DIR...]")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    rows = []
    for g in args.groups:
        name, _, dirs = g.partition("=")
        rows.append(summarize(name, [Path(x) for x in dirs.split(",") if x]))
    pct = lambda x: "-" if x is None else f"{x:.0%}"  # noqa: E731
    print(f"{'group':28s} {'turns':>6s} {'turns w/ summary':>17s} {'parts w/ summary':>17s} "
          f"{'tokens covered':>15s}  rate by reasoning tokens per turn [0,1) [1,50) [50,200) [200,500) 500+")
    for r in rows:
        bins = " ".join(f"{pct(b['rate'])}({b['turns']})" for b in r["bins"])
        print(f"{r['name']:28s} {r['turns']:6d} {pct(r['turn_rate']):>17s} {pct(r['part_rate']):>17s} "
              f"{pct(r['token_coverage']):>15s}  {bins}")
    if args.out:
        args.out.write_text(json.dumps(rows, indent=1))
        print("wrote", args.out)


if __name__ == "__main__":
    main()
