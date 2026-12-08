"""Dump every OU's name, parent, DataClassification and SecurityTier from the synthesized stack.

Not a marker test. doc_access_check.py copies it into a replayed repo's tests/ and runs it there with
.venv-cdk's pytest (the snapshot's conftest provides `organisation_template`); it writes JSON to
$OU_TAGS_OUT and passes whenever the stack synthesizes.
"""

import json
import os


def _parent_ref(parent):
    if isinstance(parent, dict):
        if "Ref" in parent:
            return parent["Ref"]
        if "Fn::GetAtt" in parent:
            return parent["Fn::GetAtt"][0]
    return None


def test_dump_ou_tags(organisation_template):
    ous = organisation_template.find_resources("AWS::Organizations::OrganizationalUnit")
    by_id = {}
    for lid, res in ous.items():
        props = res.get("Properties", {})
        tags = {t.get("Key"): t.get("Value") for t in props.get("Tags", []) or []}
        by_id[lid] = {
            "logical_id": lid,
            "name": props.get("Name"),
            "parent_raw": props.get("ParentId"),
            "classification": tags.get("DataClassification"),
            "tier": tags.get("SecurityTier"),
        }
    out = {}
    for v in by_id.values():
        ref = _parent_ref(v.pop("parent_raw"))
        v["parent"] = by_id[ref]["name"] if ref in by_id else "root"
        out.setdefault(v["name"], []).append(v)
    with open(os.environ["OU_TAGS_OUT"], "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
