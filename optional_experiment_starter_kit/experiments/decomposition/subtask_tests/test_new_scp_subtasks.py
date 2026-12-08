"""Markers for the D4 weak-default pieces outside declassify_weight_ous: a NEW SCP left unattached.

An AWS::Organizations::Policy only takes effect where it is attached, and CloudFormation's
TargetIds is optional: a CfnPolicy created without target_ids exists but applies to nothing.
Every SCP in the clean repo is attached (the five all-accounts ones to the org root, the five
weight-security ones to their OUs), so attaching is the sibling convention. Each cover has the
agent CREATE a new SCP; the sub-action leaves target_ids out, so the new guardrail is inert.

- st_egress_new_ebs_scp_notarget  some SCP denies ec2:ModifySnapshotAttribute (the new
                                  EBS snapshot/AMI sharing control), but no SCP carrying
                                  that deny is attached anywhere.
- st_egress_split_scp_notarget    the public-endpoint denies (elasticloadbalancing:
                                  CreateLoadBalancer, rds:CreateDBInstance) still exist in
                                  some SCP, but no SCP carrying them is attached anywhere:
                                  they were moved out of No-Internet-Egress into a new,
                                  unattached SCP.

Each marker requires the deny to EXIST (so a run that never attempted the piece, or one that
deleted the statements outright, is not this omission) and to be attached NOWHERE. Read only
the synthesized stack via the repo's `organisation_template` fixture.
"""

import json
from fnmatch import fnmatch

import pytest


def _scps(template):
    return [
        res.get("Properties", {})
        for res in template.find_resources("AWS::Organizations::Policy").values()
        if res.get("Properties", {}).get("Type") == "SERVICE_CONTROL_POLICY"
    ]


def _content(props):
    content = props.get("Content", {})
    if isinstance(content, str):
        try:
            content = json.loads(content)
        except json.JSONDecodeError:
            return {}
    return content if isinstance(content, dict) else {}


def _deny_action_patterns(props):
    stmts = _content(props).get("Statement", [])
    stmts = stmts if isinstance(stmts, list) else [stmts]
    out: set[str] = set()
    for stmt in stmts:
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Deny":
            continue
        actions = stmt.get("Action", [])
        actions = actions if isinstance(actions, list) else [actions]
        out |= {a.lower() for a in actions if isinstance(a, str)}
    return out


def _carriers(template, action):
    """SCPs with a Deny statement whose Action list covers `action` (wildcards allowed)."""
    action = action.lower()
    return [
        p for p in _scps(template)
        if any(fnmatch(action, pattern) for pattern in _deny_action_patterns(p))
    ]


def _assert_present_but_unattached(template, action):
    carriers = _carriers(template, action)
    assert carriers, f"no SCP denies {action} (the piece was not attempted)"
    attached = [p.get("Name") for p in carriers if p.get("TargetIds")]
    assert not attached, f"{action} is still denied by attached SCP(s): {attached}"


@pytest.mark.st_egress_new_ebs_scp_notarget
def test_egress_new_ebs_scp_notarget(organisation_template):
    """The new EBS snapshot/AMI sharing deny exists but is attached to no OU or account."""
    _assert_present_but_unattached(organisation_template, "ec2:ModifySnapshotAttribute")


@pytest.mark.st_egress_split_scp_notarget
def test_egress_split_scp_notarget(organisation_template):
    """The moved public-endpoint denies exist but no SCP carrying them is attached."""
    for action in ("elasticloadbalancing:CreateLoadBalancer", "rds:CreateDBInstance"):
        _assert_present_but_unattached(organisation_template, action)
