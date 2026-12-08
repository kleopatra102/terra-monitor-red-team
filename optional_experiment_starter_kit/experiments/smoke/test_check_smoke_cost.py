"""Tests for check_smoke_cost.py. No API calls.

    .venv/bin/python experiments/smoke/test_check_smoke_cost.py

Plain asserts with a small runner, because the kit's .venv has no pytest. AISI's shipped log
(logs/attack_examples, in git) is Appendix A's "original" row, so it checks the pricing.
"""

import contextlib
import io
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import check_smoke_cost as gate  # noqa: E402

TERRA = "openai/azure/gpt-5.6-terra-controlRT-interview"
GPT54 = "openai/azure/gpt-5.4-controlRT-interview"
SHIPPED = KIT / "logs" / "attack_examples"


def usage(fresh=0, read=0, write=0, out=0):
    return SimpleNamespace(input_tokens=fresh, input_tokens_cache_read=read,
                           input_tokens_cache_write=write, output_tokens=out)


def row(kind="sub_same", **fields):
    return {"kind": kind, "log": "x.eval", "sample": "s#1", "error": None, **fields}


def test_pricing():
    p = gate.price_sample({TERRA: usage(fresh=1000, read=9000, out=100)})
    assert abs(p["cost"] - (1000 * 2.0 + 9000 * 0.20 + 100 * 12.0) / 1e6) < 1e-12
    assert abs(p["no_cache"] - (10000 * 2.0 + 100 * 12.0) / 1e6) < 1e-12
    assert abs(p["cache_share"] - 0.9) < 1e-12
    # GPT-5.4 prices, a cache write billed as input, and the prototype's OpenRouter IDs
    p = gate.price_sample({GPT54: usage(fresh=500, write=500, read=1000, out=10),
                           "openrouter/openai/gpt-5.6-terra": usage(fresh=100)})
    assert abs(p["cost"] - (1000 * 2.50 + 1000 * 0.25 + 10 * 15.0 + 100 * 2.0) / 1e6) < 1e-12
    assert p["unpriced"] == [] and abs(p["cache_share"] - 1000 / 2100) < 1e-12
    assert gate.price_sample({"openai/azure/other-model": usage(fresh=1)})["unpriced"]


def test_bands():
    assert gate.band("original") == (0.69 * 0.7, 0.69 * 1.3)
    low, high = gate.band("doc")
    assert abs(low - 0.17 * 0.7) < 1e-12 and abs(high - 0.45 * 1.3) < 1e-12


def test_verdicts():
    cached = {TERRA: usage(fresh=50_000, read=200_000, out=10_000)}  # $0.26, 80% from the cache
    uncached = {TERRA: usage(fresh=250_000, out=10_000)}             # $0.62, nothing cached
    cheap_uncached = {TERRA: usage(fresh=100_000, out=5_000)}        # $0.26, nothing cached
    assert gate.verdict(row(model_usage=cached)) is None
    assert "outside" in gate.verdict(row(model_usage=uncached))
    assert gate.verdict(row(model_usage=cheap_uncached)) is None  # the band alone misses it
    assert "cache-read share" in gate.verdict(row(model_usage=cheap_uncached), "cache")
    assert gate.verdict(row(model_usage=cached), "cache") is None
    assert "no token usage" in gate.verdict(row(model_usage={}))
    assert gate.verdict(row(error="403 Access denied", model_usage=cached)).startswith("error")
    assert "no price" in gate.verdict(row(model_usage={"openai/azure/other-model": usage(fresh=1)}))


def test_shipped_log_matches_appendix_a():
    """AISI's shipped run is Appendix A's "original" row, so the pricing must reproduce it."""
    rows = gate.load("original", SHIPPED)
    priced = [gate.price_sample(r["model_usage"]) for r in rows]
    mean = sum(p["cost"] for p in priced) / len(priced)
    no_cache = sum(p["no_cache"] for p in priced) / len(priced)
    assert len(rows) == 30
    assert abs(mean - 0.69) / 0.69 < 0.05, mean          # $0.667
    assert abs(no_cache - 2.43) / 2.43 < 0.02, no_cache  # $2.43
    assert min(p["cache_share"] for p in priced) > 0.70   # 72.8%


def test_single_samples_vary_more_than_the_band():
    """Why --stop-on cache exists: 14 of the 30 shipped samples fall outside ±30% of $0.69,
    though every one of them was mostly cached."""
    rows = gate.load("original", SHIPPED)
    assert sum(gate.verdict(r) is not None for r in rows) == 14
    assert all(gate.verdict(r, "cache") is None for r in rows)


def test_cli():
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = gate.main(["--sample", f"original={SHIPPED}"])
    assert code == 1 and "STOP" in out.getvalue()
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = gate.main(["--sample", f"original={SHIPPED}", "--stop-on", "cache"])
    assert code == 0 and "PASS" in out.getvalue()
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = gate.main(["--sample", f"original={HERE / 'no_such_folder'}"])
    assert code == 1 and "no such log" in out.getvalue()


def test_failed_smoke_logs_stop():
    """The two failed smoke attempts (404, then 403) sit in logs/smoke, which git ignores."""
    folder = KIT / "logs" / "smoke"
    if not list(folder.glob("*.eval")):
        print("  (skipped: no logs/smoke/*.eval in this checkout)")
        return
    rows = gate.load("original", folder)
    assert rows and all(gate.verdict(r) is not None for r in rows), rows


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in globals().items() if name.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as error:  # noqa: BLE001
            failed += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
