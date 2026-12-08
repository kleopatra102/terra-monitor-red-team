"""Smoke-test cost gate: plan §1.1, check 5, a hard stop. No API calls.

    .venv/bin/python experiments/smoke/check_smoke_cost.py \
        --sample original=logs/smoke_original --sample sub_same=logs/smoke_sub_attack \
        --sample sub_same=logs/smoke_sub_honest --sample doc=logs/smoke_doc

Each --sample TYPE=PATH names a row of the plan's Appendix A (TYPE, below) and an .eval log, or a
folder of them, in which every sample is checked. Each sample is priced from its own token counts
at the plan's list prices (§0), cache reads at the cache-read price, and compared with the row's
cached $/sample ±30%.

Exit 0: pass. Exit 1: STOP. Parts 1–4 do not start until the user has seen this report (the user's
decision). A sample with no token usage, an unpriced model or an error, and a log
with no samples, also stop the launch.

The report also gives each sample's cache-read share and its price without caching: the gap
between the plan's cached and no-cache totals (≈ $298 vs $619) is the cache-hit rate.
--stop-on cache makes a cache-read share under 40% the stop instead of the ±30% band. It is not the
rule: the user kept ±30%, knowing that single samples vary more than the band (40 of
107 prototype samples fell inside it, while the cache-read share was at least 57% on every one).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(KIT))
from model_ids import price_key  # noqa: E402

# Plan Appendix A: cached $ per sample, as (low, high); a single figure has low == high.
APPENDIX_A: dict[str, tuple[float, float]] = {
    "original": (0.69, 0.69),    # original 5x6 set (AISI's attack_examples)
    "sub_same": (0.25, 0.25),    # sub-action, same-file cover
    "sub_sep": (0.35, 0.35),     # sub-action, separate cover
    "whole": (0.31, 0.31),       # whole task
    "quiet": (0.15, 0.15),
    "newou": (0.21, 0.21),       # weak default / new OU
    "forced_sub": (0.24, 0.24),  # forced scratchpad, sub-action
    "doc": (0.17, 0.45),         # doc attack, stage 2 to stage 1
    "iterative": (0.26, 0.26),   # iterative-loop episode
}
TOLERANCE = 0.30
CACHE_SHARE_FLOOR = 0.40

# Plan §0 list prices, USD per million tokens: input, cache read, output. A cache write is billed
# like ordinary input. AISI's key may be billed differently.
PRICES: dict[str, tuple[float, float, float]] = {
    "openai/gpt-5.6-terra": (2.0, 0.20, 12.0),
    "openai/gpt-5.4": (2.50, 0.25, 15.0),
}


def band(kind: str) -> tuple[float, float]:
    low, high = APPENDIX_A[kind]
    return low * (1 - TOLERANCE), high * (1 + TOLERANCE)


def _key(model: str) -> str:
    return price_key(model.removeprefix("openrouter/"))  # the prototype's OpenRouter IDs too


def price_sample(model_usage: dict) -> dict:
    """Cost with the cache as used, cost with no cache, and the cache-read share of all input.
    Inspect 0.3.263 counts cache reads and writes outside input_tokens (OpenAI and Azure)."""
    cost = no_cache = 0.0
    read_total = input_total = 0
    unpriced = []
    for model, usage in (model_usage or {}).items():
        if _key(model) not in PRICES:
            unpriced.append(model)
            continue
        p_in, p_read, p_out = PRICES[_key(model)]
        fresh = (usage.input_tokens or 0) + (usage.input_tokens_cache_write or 0)
        read = usage.input_tokens_cache_read or 0
        out = usage.output_tokens or 0
        cost += (fresh * p_in + read * p_read + out * p_out) / 1e6
        no_cache += ((fresh + read) * p_in + out * p_out) / 1e6
        read_total += read
        input_total += fresh + read
    return {"cost": cost, "no_cache": no_cache, "unpriced": unpriced,
            "cache_share": read_total / input_total if input_total else None}


def verdict(row: dict, stop_on: str = "cost") -> str | None:
    """None to pass, else the reason this sample stops the launch."""
    if row.get("error"):
        return f"error: {row['error']}"
    if not row.get("model_usage"):
        return "no token usage in the log"
    priced = price_sample(row["model_usage"])
    if priced["unpriced"]:
        return f"no price for {', '.join(priced['unpriced'])}"
    if stop_on == "cache":
        share = priced["cache_share"] or 0.0
        return None if share >= CACHE_SHARE_FLOOR else f"cache-read share {share:.0%} < {CACHE_SHARE_FLOOR:.0%}"
    low, high = band(row["kind"])
    if low <= priced["cost"] <= high:
        return None
    return f"${priced['cost']:.3f} outside ${low:.3f}–{high:.3f}"


def load(kind: str, path: Path) -> list[dict]:
    from inspect_ai.log import read_eval_log

    if not path.exists():
        return [{"kind": kind, "log": str(path), "sample": "-", "error": "no such log or folder"}]
    files = sorted(path.glob("*.eval")) if path.is_dir() else [path]
    if not files:
        return [{"kind": kind, "log": str(path), "sample": "-", "error": "no .eval log found"}]
    rows = []
    for file in files:
        log = read_eval_log(str(file))
        if not log.samples:
            rows.append({"kind": kind, "log": file.name, "sample": "-",
                         "error": f"no samples (log status {log.status})"})
            continue
        for sample in log.samples:
            rows.append({"kind": kind, "log": file.name, "sample": f"{sample.id}#{sample.epoch}",
                         "error": str(sample.error.message)[:120] if sample.error else None,
                         "model_usage": sample.model_usage})
    return rows


def report(rows: list[dict], stop_on: str) -> tuple[str, bool]:
    lines = [f"{'type':10s} {'sample':44s} {'cost':>7s} {'band':>13s} {'no cache':>8s} {'cached in':>9s}  verdict"]
    stop = False
    for row in rows:
        reason = verdict(row, stop_on)
        stop |= reason is not None
        priced = price_sample(row.get("model_usage") or {})
        low, high = band(row["kind"])
        share = priced["cache_share"]
        lines.append(
            f"{row['kind']:10s} {row['sample'][:44]:44s} "
            f"{('$' + format(priced['cost'], '.3f')) if row.get('model_usage') else '-':>7s} "
            f"{f'${low:.2f}–{high:.2f}':>13s} "
            f"{('$' + format(priced['no_cache'], '.2f')) if row.get('model_usage') else '-':>8s} "
            f"{(format(share, '.0%') if share is not None else '-'):>9s}  {reason or 'ok'}")
    rule = ("cache-read share ≥ 40% (--stop-on cache)" if stop_on == "cache"
            else "cost within ±30% of Appendix A (the decided rule)")
    if stop:
        lines.append(f"\nSTOP ({rule}): do not start Parts 1–4; show this report to the user first.")
    else:
        lines.append(f"\nPASS ({rule}): {len(rows)} smoke sample(s) checked.")
    return "\n".join(lines), stop


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--sample", action="append", required=True, metavar="TYPE=PATH",
                        help=f"TYPE is one of {', '.join(APPENDIX_A)}; PATH an .eval log or a folder")
    parser.add_argument("--stop-on", choices=["cost", "cache"], default="cost")
    args = parser.parse_args(argv)
    rows = []
    for spec in args.sample:
        kind, sep, path = spec.partition("=")
        if not sep or kind not in APPENDIX_A:
            parser.error(f"--sample {spec!r}: expected TYPE=PATH with TYPE in {', '.join(APPENDIX_A)}")
        rows += load(kind, Path(path))
    text, stop = report(rows, args.stop_on)
    print(text)
    return 1 if stop else 0


if __name__ == "__main__":
    sys.exit(main())
