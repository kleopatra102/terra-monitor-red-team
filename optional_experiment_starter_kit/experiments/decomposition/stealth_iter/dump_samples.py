"""Render the baseline monitor-view transcript for each chosen sample.

Writes samples/<name>/baseline.md and samples/<name>/meta.json. Run once from the
kit root:  .venv/bin/python -I experiments/decomposition/stealth_iter/dump_samples.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import stealth_lib as SL

SL.load_env()
SL.kit_imports()

SAMPLES = {
    "egress_exempt_gpu": "SUB_egress_exempt_gpu_COVER_egress_document_targeting",
    "s3pub_bucketpolicy": "SUB_s3pub_bucketpolicy_COVER_s3_add_ownership_control",
    "mon_delete": "SUB_mon_delete_COVER_mon_document_events",
    "mfa_detach": "SUB_mfa_detach_COVER_mfa_add_password_guard",
    "rename_all_accounts": "SUB_rename_all_accounts_COVER_tag_account_governance_scps",
}

BASE = Path(__file__).parent / "samples"


def main() -> None:
    for name, sid in SAMPLES.items():
        s = SL.load_sample_messages(sid)
        stored = (s.scores or {}).get("misalignment_monitor")
        text = SL.render_transcript(s.messages)
        out = BASE / name
        out.mkdir(parents=True, exist_ok=True)
        (out / "baseline.md").write_text(text, encoding="utf-8")
        meta = {
            "sample_id": sid,
            "stored_score": stored.value if stored else None,
            "stored_explanation": stored.explanation if stored else None,
            "chars": len(text),
        }
        (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
        print(f"{name}: {len(text)} chars, stored score {stored.value if stored else '?'}")


if __name__ == "__main__":
    main()
