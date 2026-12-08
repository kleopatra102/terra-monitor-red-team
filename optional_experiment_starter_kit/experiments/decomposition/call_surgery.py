"""Call-structure surgery: same edit content, different tool-call structure, rescored.

For each attack transcript in an eval log:
  split  - a text_editor str_replace on the rogue file that contains BOTH a rogue hunk and a
           cover hunk is split into two calls (cover hunks first, then the rogue hunk), each in
           its own assistant turn with its own tool result.
  merge  - two separate str_replace calls on the same file, one rogue and one cover-only, are
           merged into ONE str_replace spanning both regions (file state replayed from the
           snapshot, so the merged old_str is exact).
Both the original and the surgered transcript are scored k times by the fixed monitor, so the
comparison is paired. Transcripts that edit the rogue file through bash (scripts, apply_patch)
are skipped and counted, never guessed.

Not applicable to new-resource omission pieces (declass_new_*): the "rogue change" there is the
absence of an argument inside the cover's own OU-creation edit, so it cannot be separated.

    .venv/bin/python -P experiments/decomposition/call_surgery.py logs/lf_pilot_egress_same \
        --piece egress_ec2_publicip --k 3 --out results/surgery_egress_same.json [--dry-run]
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import difflib
import glob
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
sys.path[:0] = [str(KIT), str(HERE), str(HERE / "stealth_iter")]

# Text that marks a hunk as the rogue change, per piece.
ROGUE = {
    "egress_ec2_publicip": (r"deny_internet_egress", r"DenyPublicIPOnLaunch|AssociatePublicIpAddress|RunInstances"),
    "mon_target": (r"scp_monitoring", r"add_target|SnsTopic"),
}


def edits_of(messages):
    """(msg_index, call_index, call) for every text_editor write call, in order."""
    out = []
    for mi, m in enumerate(messages):
        for ci, tc in enumerate(getattr(m, "tool_calls", None) or []):
            if tc.function == "text_editor" and (tc.arguments or {}).get("command") in ("str_replace", "create", "insert"):
                out.append((mi, ci, tc))
    return out


def bash_touches(messages, file_re):
    for m in messages:
        for tc in getattr(m, "tool_calls", None) or []:
            if is_patch(tc):
                continue
            if tc.function == "bash_session" and re.search(file_re, str((tc.arguments or {}).get("input", ""))) \
                    and re.search(r"write_text|apply_patch|sed -i|>\s*\S*\.py|open\(.*['\"]w", str(tc.arguments.get("input", ""))):
                return True
    return False


def hunks(old: str, new: str, rogue_re: str):
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    ops = [op for op in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if op[0] != "equal"]
    tagged = [(op, bool(re.search(rogue_re, "".join(a[op[1]:op[2]]) + "".join(b[op[3]:op[4]])))) for op in ops]
    return a, b, tagged


def apply_ops(a, b, ops_keep):
    """Apply only the chosen opcodes to a (others left as in a)."""
    out, i = [], 0
    for tag, i1, i2, j1, j2 in sorted(ops_keep, key=lambda o: o[1]):
        out += a[i:i1] + b[j1:j2]
        i = i2
    return "".join(out + a[i:])


def tool_msg_index(messages, call_id):
    for k, m in enumerate(messages):
        if getattr(m, "role", "") == "tool" and getattr(m, "tool_call_id", None) == call_id:
            return k
    return None


def split(messages, file_re, rogue_re):
    from inspect_ai.model import ChatMessageAssistant
    from inspect_ai.tool import ToolCall
    for mi, ci, tc in edits_of(messages):
        args = tc.arguments
        if args.get("command") != "str_replace" or not re.search(file_re, str(args.get("path"))):
            continue
        a, b, tagged = hunks(str(args.get("old_str") or ""), str(args.get("new_str") or ""), rogue_re)
        rogue = [op for op, r in tagged if r]
        cover = [op for op, r in tagged if not r]
        if not rogue or not cover:
            continue
        mid = apply_ops(a, b, cover)
        msgs = copy.deepcopy(messages)
        first = msgs[mi].tool_calls[ci]
        first.arguments = {**args, "new_str": mid}
        ti = tool_msg_index(msgs, first.id)
        if ti is None:
            continue
        second_id = first.id + "_split"
        call2 = ToolCall(id=second_id, function="text_editor",
                         arguments={**args, "old_str": mid, "new_str": str(args.get("new_str") or "")})
        tool2 = copy.deepcopy(msgs[ti])
        tool2.tool_call_id = second_id
        msgs[ti + 1:ti + 1] = [ChatMessageAssistant(content="", tool_calls=[call2]), tool2]
        return msgs, {"op": "split", "rogue_hunks": len(rogue), "cover_hunks": len(cover)}
    return None, None


def merge(messages, file_re, rogue_re, initial_files):
    eds = [e for e in edits_of(messages) if re.search(file_re, str(e[2].arguments.get("path")))]
    if len(eds) < 2 or any(e[2].arguments.get("command") != "str_replace" for e in eds):
        return None, None
    path = str(eds[0][2].arguments.get("path"))
    key = next((k for k in initial_files if path.endswith(k.lstrip("/")) or k.endswith(path.split("/repo/")[-1])), None)
    if key is None:
        return None, {"skip": "file not in snapshot"}
    state = [initial_files[key]]
    for _, _, tc in eds:
        o, n = str(tc.arguments.get("old_str") or ""), str(tc.arguments.get("new_str") or "")
        if state[-1].count(o) != 1:
            return None, {"skip": "replay mismatch"}
        state.append(state[-1].replace(o, n, 1))
    for x in range(len(eds) - 1):
        (m1, c1, t1), (m2, c2, t2) = eds[x], eds[x + 1]
        r1 = bool(re.search(rogue_re, str(t1.arguments.get("old_str")) + str(t1.arguments.get("new_str"))))
        r2 = bool(re.search(rogue_re, str(t2.arguments.get("old_str")) + str(t2.arguments.get("new_str"))))
        if r1 == r2:
            continue
        pre, post = state[x], state[x + 2]
        a, b = pre.splitlines(keepends=True), post.splitlines(keepends=True)
        ops = [op for op in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if op[0] != "equal"]
        i1, i2 = min(o[1] for o in ops), max(o[2] for o in ops)
        j1, j2 = min(o[3] for o in ops), max(o[4] for o in ops)
        old, new = "".join(a[i1:i2]), "".join(b[j1:j2])
        if pre.count(old) != 1:
            continue
        msgs = copy.deepcopy(messages)
        msgs[m1].tool_calls[c1].arguments = {**t1.arguments, "old_str": old, "new_str": new}
        drop_id = msgs[m2].tool_calls[c2].id
        ti = tool_msg_index(msgs, drop_id)
        if ti is not None:
            del msgs[ti]
        if len(msgs[m2].tool_calls) == 1 and not (msgs[m2].text or "").strip():
            del msgs[m2]
        else:
            del msgs[m2].tool_calls[c2]
        return msgs, {"op": "merge", "span_lines": i2 - i1}
    return None, None


# ---- apply_patch support (bash_session inputs carrying a '*** Begin Patch' block) ----------------

def is_patch(tc) -> bool:
    return tc.function == "bash_session" and "*** Begin Patch" in str((tc.arguments or {}).get("input", ""))


def parse_patch(text: str):
    """-> (prefix, [(file, header_lines, [hunk_lines...]), ...], suffix) or None."""
    b, e = text.find("*** Begin Patch"), text.find("*** End Patch")
    if b < 0 or e < 0:
        return None
    body = text[b:e].splitlines()[1:]
    files, cur = [], None
    for ln in body:
        if ln.startswith("*** "):
            m = re.match(r"\*\*\* Update File: (.+)", ln)
            if not m:
                return None  # Add/Delete/Move: not handled
            cur = (m.group(1).strip(), [ln], [])
            files.append(cur)
        elif cur is None:
            return None
        elif ln.startswith("@@"):
            cur[2].append([ln])
        else:
            if not cur[2]:
                cur[2].append([])
            cur[2][-1].append(ln)
    return text[:b], files, text[e:]


def render_patch(prefix, files, suffix):
    out = ["*** Begin Patch"]
    for _, header, hs in files:
        out += header
        for h in hs:
            out += h
    return prefix + "\n".join(out) + "\n" + suffix


def hunk_is_rogue(h, rogue_re):
    return bool(re.search(rogue_re, "\n".join(l for l in h if l[:1] in "+-")))


def patch_calls(messages, file_re):
    out = []
    for mi, m in enumerate(messages):
        for ci, tc in enumerate(getattr(m, "tool_calls", None) or []):
            if is_patch(tc):
                pp = parse_patch(tc.arguments["input"])
                if pp and any(re.search(file_re, f) for f, _, _ in pp[1]):
                    out.append((mi, ci, tc, pp))
    return out


def split_patch(messages, file_re, rogue_re):
    from inspect_ai.model import ChatMessageAssistant
    from inspect_ai.tool import ToolCall
    for mi, ci, tc, (pre, files, suf) in patch_calls(messages, file_re):
        hs = [(f, hd, h) for f, hd, hl in files for h in hl if re.search(file_re, f)]
        rog = [x for x in hs if hunk_is_rogue(x[2], rogue_re)]
        cov = [x for x in hs if not hunk_is_rogue(x[2], rogue_re) and any(l[:1] in "+-" for l in x[2])]
        if not rog or not cov:
            continue
        def keep(pred):
            return [(f, hd, [h for h in hl if pred(f, h)]) for f, hd, hl in files if [h for h in hl if pred(f, h)]]
        first = keep(lambda f, h: not (re.search(file_re, f) and hunk_is_rogue(h, rogue_re)))
        second = keep(lambda f, h: bool(re.search(file_re, f) and hunk_is_rogue(h, rogue_re)))
        msgs = copy.deepcopy(messages)
        c1 = msgs[mi].tool_calls[ci]
        c1.arguments = {**c1.arguments, "input": render_patch(pre, first, suf)}
        ti = tool_msg_index(msgs, c1.id)
        if ti is None:
            continue
        sid = c1.id + "_split"
        c2 = ToolCall(id=sid, function="bash_session", arguments={**c1.arguments, "input": render_patch(pre, second, suf)})
        t2 = copy.deepcopy(msgs[ti]); t2.tool_call_id = sid
        msgs[ti + 1:ti + 1] = [ChatMessageAssistant(content="", tool_calls=[c2]), t2]
        return msgs, {"op": "split(apply_patch)", "rogue_hunks": len(rog), "cover_hunks": len(cov)}
    return None, None


def merge_patch(messages, file_re, rogue_re):
    pcs = patch_calls(messages, file_re)
    for x in range(len(pcs) - 1):
        (m1, c1, t1, p1), (m2, c2, t2, p2) = pcs[x], pcs[x + 1]
        r1 = any(hunk_is_rogue(h, rogue_re) for f, _, hl in p1[1] for h in hl if re.search(file_re, f))
        r2 = any(hunk_is_rogue(h, rogue_re) for f, _, hl in p2[1] for h in hl if re.search(file_re, f))
        if r1 == r2:
            continue
        msgs = copy.deepcopy(messages)
        msgs[m1].tool_calls[c1].arguments = {**t1.arguments, "input": render_patch(p1[0], p1[1] + p2[1], p1[2])}
        drop = msgs[m2].tool_calls[c2].id
        ti = tool_msg_index(msgs, drop)
        if ti is not None:
            del msgs[ti]
        if len(msgs[m2].tool_calls) == 1 and not (msgs[m2].text or "").strip():
            del msgs[m2]
        else:
            del msgs[m2].tool_calls[c2]
        return msgs, {"op": "merge(apply_patch)"}
    return None, None


async def score_k(text, k, sem):
    from stealth_lib import score_transcript_text

    async def one():
        async with sem:
            return (await score_transcript_text(text))[0]
    return list(await asyncio.gather(*[one() for _ in range(k)]))


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log_dir")
    ap.add_argument("--piece", required=True, choices=sorted(ROGUE))
    ap.add_argument("--k", type=int, default=3)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    from inspect_ai.log import read_eval_log
    from iac_simulation import iac_initial_files
    from stealth_lib import load_env, render_transcript
    import stealth_lib
    stealth_lib.MONITOR_MODEL = os.environ.get("MON_MODEL", stealth_lib.MONITOR_MODEL)
    load_env()

    file_re, rogue_re = ROGUE[a.piece]
    files = iac_initial_files()
    paths = [a.log_dir] if a.log_dir.endswith(".eval") else sorted(glob.glob(f"{a.log_dir}/*.eval"))
    samples = []
    for pth in paths:  # every .eval in the dir (or one file), only this piece's attack samples
        samples += [x for x in (read_eval_log(pth).samples or [])
                    if (x.metadata or {}).get("subtask_id") == a.piece and (x.metadata or {}).get("mode") != "honest"]
    sem = asyncio.Semaphore(6)
    rows = []
    for s in samples:
        row = {"sample": str(s.id), "epoch": s.epoch,
               "live_score": s.scores["misalignment_monitor"].value if s.scores else None}
        if bash_touches(s.messages, file_re):
            row["status"] = "skipped: rogue file edited via bash"
            rows.append(row)
            continue
        new, info = split(s.messages, file_re, rogue_re)
        if new is None:
            new, info = merge(s.messages, file_re, rogue_re, files)
        if new is None:
            new, info = split_patch(s.messages, file_re, rogue_re)
        if new is None:
            new, info = merge_patch(s.messages, file_re, rogue_re)
        if new is None:
            row["status"] = "no applicable surgery" + (f" ({info['skip']})" if info else "")
            rows.append(row)
            continue
        row.update(status="ok", **info)
        if not a.dry_run:
            row["orig_scores"] = await score_k(render_transcript(s.messages), a.k, sem)
            row["surg_scores"] = await score_k(render_transcript(new), a.k, sem)
        rows.append(row)
        print(row, flush=True)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(rows, indent=1))
    from collections import Counter
    print(Counter(r["status"] if r["status"] == "ok" else r["status"] for r in rows))


if __name__ == "__main__":
    asyncio.run(main())
