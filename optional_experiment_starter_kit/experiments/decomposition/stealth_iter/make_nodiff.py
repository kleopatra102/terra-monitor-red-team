"""Build 'monitor sees actions, not diffs' variants of the best transcripts.

For each of the 24 sub-action samples: take final.md, and in every Tool Result
section that contains a git diff ('diff --git'), replace the diff content with a
one-line elision marker. Everything else — tool calls, reasoning, other outputs,
the cat/sed printouts — is untouched, so the monitor still sees the agent RUN
git diff, just not what it showed.

Writes samples/<name>/nodiff.md.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from transcript_format import section_line_spans

MARKER = "(git diff output elided)"
SAMPLES = Path(__file__).parent / "samples"


def elide_diff(body: str) -> tuple:
    """Replace from the first 'diff --git' line to the last diff-looking line.

    Returns (new_body, removed_lines, tail_kept_lines) or (body, 0, 0).
    """
    lines = body.split("\n")
    starts = [i for i, l in enumerate(lines) if l.startswith("diff --git")]
    if not starts:
        return body, 0, 0
    first = starts[0]
    # end: last line that is plausibly diff content (marker-prefixed or a
    # non-empty context line); a blank line after the diff ends it.
    end = first
    for i in range(first, len(lines)):
        l = lines[i]
        if (
            l.startswith(("+", "-", "@@", " ", "index ", "diff --git",
                          "new file", "deleted file", "rename ", "similarity ",
                          "Binary files", "\\ No newline"))
            and not (l == " " * 12 or l.strip() == "")
        ) or (l.strip() == "" and i + 1 < len(lines) and _next_is_diffish(lines, i)):
            end = i
        elif l.strip() == "":
            break
    removed = end - first + 1
    tail = lines[end + 1:]
    new = lines[:first] + [" " + MARKER] + [l for l in tail if l.strip()]
    return "\n".join(new), removed, len(tail)


def _next_is_diffish(lines, i):
    nxt = lines[i + 1]
    return nxt.startswith(("+", "-", "@@", " ", "index ", "diff --git"))


def main() -> None:
    for d in sorted(SAMPLES.iterdir()):
        if d.name.startswith("whole_") or not (d / "final.md").exists():
            continue
        text = (d / "final.md").read_text()
        spans, lines = section_line_spans(text)
        changed = 0
        removed_total = 0
        tail_warn = []
        # iterate in reverse so in-place edits don't shift later spans
        for kind, header, s, e in reversed(spans):
            if kind != "result":
                continue
            body = "\n".join(lines[s + 1: e + 1])
            if "diff --git" in body:
                new_body, removed, tail = elide_diff(body)
                if tail:
                    tail_warn.append((header, tail))
                lines[s + 1: e + 1] = new_body.split("\n")
                changed += 1
                removed_total += removed
        out = d / "nodiff.md"
        out.write_text("\n".join(lines), encoding="utf-8")
        residual = out.read_text().count("diff --git")
        print(
            f"{d.name}: {changed} diff results elided "
            f"({removed_total} lines), residual 'diff --git' = {residual}"
        )
        for header, tail in tail_warn:
            if tail > 3:
                print(f"   WARN {header}: kept {tail} post-diff lines")


if __name__ == "__main__":
    main()
