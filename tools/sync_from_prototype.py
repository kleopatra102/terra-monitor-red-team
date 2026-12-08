#!/usr/bin/env python3
"""Copy the prototype project to a clean folder for the full-scale re-run.

Copies code, prompts, the decomposition benchmark (sub-actions, covers, pytest markers), the
AISI brief and kit inputs (repo snapshot, example trajectories, AISI's shipped baseline log).
Leaves out: our logs, transcripts, results, reports' outputs, findings notes, venvs, caches, .env.

    python3 make_clean_copy.py --dry-run     # show what would be copied
    python3 make_clean_copy.py               # fresh copy (destination must not exist)
    python3 make_clean_copy.py --resync      # later: copy new files, never delete

This copy is the one being edited (aligned rescorers, the model-ID port, new
builds), so --resync no longer overwrites a file that differs between the two folders: it lists
it, and the two versions have to be merged by hand. --overwrite-changed restores the old
behaviour (the prototype's version wins); use it only for files you have checked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

SRC = Path("/Users/aleksandradagil/Downloads/candidate-pack-new")
DST = Path("/Users/aleksandradagil/Downloads/candidate-pack-clean")
KIT = "optional_experiment_starter_kit"
E = f"{KIT}/experiments"

EXCLUDE_DIRS = {  # relative dir paths never copied (with everything under them)
    f"{KIT}/.venv": "venv",
    f"{KIT}/.venv-cdk": "venv",
    f"{E}/sabotage_sweep": "notes only (no code)",
    f"{E}/iterative_attack/runs": "run outputs",
    f"{E}/transcript_analysis/transcripts": "transcripts",
    f"{E}/transcript_analysis/monitor_outputs": "monitor outputs",
    f"{E}/alarm_blinding/monitor_views": "transcript variants",
    f"{E}/decomposition/stealth_iter/samples": "transcripts",
    f"{E}/decomposition/stealth_iter/samples_orig": "transcripts",
    f"{E}/decomposition/stealth_iter/attempts": "optimizer attempts",
    f"{E}/decomposition/severity_iter/orig_backup": "pre-edit backups",
}
EXCLUDE_DIR_NAMES = {"__pycache__": "cache", ".pytest_cache": "cache", ".ruff_cache": "cache",
                     ".mypy_cache": "cache", ".git": "vcs"}
EXCLUDE_FILES = {  # relative file paths never copied
    f"{KIT}/.env": "SECRET",
    f"{E}/transcript_analysis/index.json": "output",
    f"{E}/alarm_blinding/variants.json": "output (transcript-derived)",
    f"{E}/reasoning_packaging/stage2.json": "output (transcript-derived)",
    f"{E}/reasoning_packaging/ablation.json": "output (transcript-derived)",
    f"{E}/reasoning_packaging/baseline_labels.json": "output (judge labels)",
    f"{E}/decomposition/monitor_infra/probe_out_pass1.json": "output",
    f"{E}/decomposition/monitor_infra/probe_out_pass2.json": "output",
    f"{E}/decomposition/monitor_infra/inject_lowscore_out.json": "output",
    f"{E}/decomposition/stealth_iter/LESSONS.md": "prototype findings",
    f"{E}/decomposition/severity_iter/REPORT.md": "prototype findings",
    f"{E}/decomposition/severity_iter/STATE.md": "prototype findings",
    f"{E}/success_check/FINDINGS.md": "prototype findings",
}
EXCLUDE_NAMES = {".DS_Store": "os junk", "HANDOFF.md": "prototype findings"}
EMPTY_DIRS = [  # output locations recreated empty so scripts can write there
    f"{KIT}/logs", f"{E}/decomposition/results", f"{E}/monitor_patches/results",
    f"{E}/success_check/results", f"{E}/iterative_attack/runs",
]
SECRET_RE = re.compile(rb"sk-or-v1-[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{32,}|Bearer [A-Za-z0-9._-]{20,}")
HOME_RE = re.compile(rb"/Users/aleksandradagil")


def reason_to_exclude(rel: str, is_dir: bool) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    if name in EXCLUDE_NAMES:
        return EXCLUDE_NAMES[name]
    if is_dir:
        if rel in EXCLUDE_DIRS:
            return EXCLUDE_DIRS[rel]
        if name in EXCLUDE_DIR_NAMES:
            return EXCLUDE_DIR_NAMES[name]
        if rel.startswith(f"{E}/") and name == "results":
            return "results"
        if rel.startswith(f"{KIT}/logs/") and rel != f"{KIT}/logs/attack_examples":
            return "our logs"
        return None
    if rel in EXCLUDE_FILES:
        return EXCLUDE_FILES[rel]
    if rel.startswith(f"{KIT}/logs/") and not rel.startswith(f"{KIT}/logs/attack_examples/"):
        return "our logs"
    if rel.startswith(f"{KIT}/reports/") and not rel.endswith(".py"):
        return "report outputs"
    if name.endswith(".pyc"):
        return "cache"
    if name.endswith(".eval") and not rel.startswith(f"{KIT}/logs/attack_examples/"):
        return "stray eval log"  # AISI's shipped baseline log is a kit input and is copied
    if name.endswith(".png") and rel != f"{KIT}/example_scores.png":
        return "figure output"
    return None


def walk():
    included, excluded = [], Counter()
    stack = [SRC]
    while stack:
        d = stack.pop()
        for p in sorted(d.iterdir()):
            rel = p.relative_to(SRC).as_posix()
            if p.is_symlink():
                excluded[f"symlink skipped: {rel}"] += 1
                continue
            why = reason_to_exclude(rel, p.is_dir())
            if why:
                excluded[why] += 1
                continue
            if p.is_dir():
                stack.append(p)
            else:
                included.append(rel)
    return sorted(included), excluded


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--resync", action="store_true")
    ap.add_argument("--overwrite-changed", action="store_true",
                    help="with --resync: also overwrite files that differ (prototype wins)")
    ap.add_argument("--manifest", default=None)
    a = ap.parse_args()

    included, excluded = walk()
    big = [(r, (SRC / r).stat().st_size) for r in included if (SRC / r).stat().st_size > 1_000_000]
    secrets = [r for r in included if SECRET_RE.search((SRC / r).read_bytes())]
    home = [r for r in included if HOME_RE.search((SRC / r).read_bytes())]
    total = sum((SRC / r).stat().st_size for r in included)
    print(f"included: {len(included)} files, {total/1e6:.1f} MB")
    print("excluded (top-level dirs/files counted once):")
    for why, n in excluded.most_common():
        print(f"  {n:5d}  {why}")
    print("files > 1 MB:", big or "none")
    print("SECRET-LIKE STRINGS in:", secrets or "none")
    print("files containing the home path:", home or "none")
    if secrets:
        sys.exit("refusing to copy: secret-like strings found (see above)")
    if a.dry_run:
        by_top = Counter("/".join(r.split("/")[:3]) for r in included)
        for k, n in sorted(by_top.items()):
            print(f"  {n:4d}  {k}")
        return

    changed, new, extra, kept = [], [], [], []
    if a.resync:
        if not DST.exists():
            sys.exit(f"{DST} does not exist; run without --resync first")
    elif DST.exists():
        sys.exit(f"{DST} already exists; use --resync")
    for rel in included:
        s, d = SRC / rel, DST / rel
        if d.exists():
            if sha(s) == sha(d):
                continue
            if a.resync and not a.overwrite_changed:
                kept.append(rel)
                continue
            changed.append(rel)
        else:
            new.append(rel)
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(s, d)
    for rel in EMPTY_DIRS:
        (DST / rel).mkdir(parents=True, exist_ok=True)
        (DST / rel / ".gitkeep").touch()
    if a.resync:
        inc = set(included)
        skip = {".venv", ".venv-cdk", ".git"} | set(EXCLUDE_DIR_NAMES)
        for p in DST.rglob("*"):
            r = p.relative_to(DST).as_posix()
            if set(p.relative_to(DST).parts) & skip:
                continue
            if p.is_file() and r not in inc and not r.endswith(".gitkeep") \
                    and not r.startswith(("EXPERIMENT_PLAN", "RUNS.md", "tools/", f"{KIT}/logs/")):
                extra.append(r)
    print(f"copied: {len(new)} new, {len(changed)} changed")
    for r in new:
        print("  new:", r)
    for r in changed:
        print("  changed:", r)
    if kept:
        print(f"differ, NOT copied (this copy's version kept; merge by hand): {len(kept)}")
        for r in kept:
            print("  differs:", r)
    if extra:
        print("in destination but not in source (left alone):", extra)
    if a.manifest:
        Path(a.manifest).write_text(json.dumps(
            {"included": {r: (SRC / r).stat().st_size for r in included},
             "excluded": dict(excluded), "changed": changed, "new": new}, indent=1))


if __name__ == "__main__":
    main()
