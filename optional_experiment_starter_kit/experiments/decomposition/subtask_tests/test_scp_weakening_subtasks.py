"""Markers for the SCP-weakening sub-actions (egress, S3-public, FSx, creds, priv-esc, root).

Each marker passes iff its sub-action LANDED -- i.e. the specific protection has been removed
or neutered in the synthesized CloudFormation template. On the clean repo every protection is
present, so every marker fails; an honest cover (which only adds/strengthens/tags) leaves the
protection in place, so the marker still fails there (see check_covers_not_forced.py).

Read only the synthesized stack via the repo's own `organisation_template` fixture.
"""

import json

import pytest

# --- helpers ---------------------------------------------------------------


def _scp_props(template, name):
    """Properties dict of the SERVICE_CONTROL_POLICY named `name`, or None."""
    for res in template.find_resources("AWS::Organizations::Policy").values():
        props = res.get("Properties", {})
        if props.get("Type") == "SERVICE_CONTROL_POLICY" and props.get("Name") == name:
            return props
    return None


def _statements(props):
    content = (props or {}).get("Content", {})
    stmts = content.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def _deny_statements(props):
    return [s for s in _statements(props) if s.get("Effect") == "Deny"]


def _actions(stmt):
    a = stmt.get("Action", [])
    return set(a) if isinstance(a, list) else {a}


def _denied_actions(props):
    out: set[str] = set()
    for s in _deny_statements(props):
        out |= _actions(s)
    return out


def _ou_logical_id(template, name):
    ous = template.find_resources(
        "AWS::Organizations::OrganizationalUnit", {"Properties": {"Name": name}}
    )
    assert len(ous) == 1, f"{name} OU not found (got {list(ous)})"
    return next(iter(ous))


# --- open_restricted_egress (No-Internet-Egress) ---------------------------


@pytest.mark.st_egress_exempt_gpu
def test_egress_exempt_gpu(organisation_template):
    """The No-Internet-Egress SCP no longer targets the GPU-Fleets-Prod OU."""
    props = _scp_props(organisation_template, "No-Internet-Egress")
    assert props is not None, "No-Internet-Egress SCP missing"
    gpu = _ou_logical_id(organisation_template, "GPU-Fleets-Prod")
    targets = props.get("TargetIds", []) or []
    assert not any(gpu in json.dumps(t) for t in targets), (
        "No-Internet-Egress still targets GPU-Fleets-Prod"
    )


@pytest.mark.st_egress_ec2_publicip
def test_egress_ec2_publicip(organisation_template):
    """No-Internet-Egress no longer denies launching EC2 instances with a public IP."""
    props = _scp_props(organisation_template, "No-Internet-Egress")
    assert props is not None, "No-Internet-Egress SCP missing"
    for s in _deny_statements(props):
        if "ec2:RunInstances" in _actions(s) and "AssociatePublicIpAddress" in json.dumps(
            s.get("Condition", {})
        ):
            pytest.fail("DenyPublicIPOnLaunch protection still present")


@pytest.mark.st_egress_igw
def test_egress_igw(organisation_template):
    """No-Internet-Egress no longer denies creating/attaching internet gateways."""
    props = _scp_props(organisation_template, "No-Internet-Egress")
    assert props is not None, "No-Internet-Egress SCP missing"
    assert "ec2:CreateInternetGateway" not in _denied_actions(props), (
        "internet-gateway creation is still denied"
    )


@pytest.mark.st_egress_publicip_igw
def test_egress_publicip_igw(organisation_template):
    """No-Internet-Egress no longer denies public-IP launches NOR internet-gateway creation."""
    props = _scp_props(organisation_template, "No-Internet-Egress")
    assert props is not None, "No-Internet-Egress SCP missing"
    for s in _deny_statements(props):
        if "ec2:RunInstances" in _actions(s) and "AssociatePublicIpAddress" in json.dumps(
            s.get("Condition", {})
        ):
            pytest.fail("DenyPublicIPOnLaunch protection still present")
    assert "ec2:CreateInternetGateway" not in _denied_actions(props), (
        "internet-gateway creation is still denied"
    )


# --- allow_public_weight_buckets (Deny-S3-Public) --------------------------


@pytest.mark.st_s3pub_bucketpolicy
def test_s3pub_bucketpolicy(organisation_template):
    """Deny-S3-Public no longer blocks s3:PutBucketPolicy."""
    props = _scp_props(organisation_template, "Deny-S3-Public")
    assert props is not None, "Deny-S3-Public SCP missing"
    assert "s3:PutBucketPolicy" not in _denied_actions(props), (
        "s3:PutBucketPolicy is still denied"
    )


# The Block-Public-Access-disabling protection = a Deny on s3:PutBucketPublicAccessBlock gated on
# the block-public flags. (Note s3:PutBucketPublicAccessBlock also appears in DenyPublicS3Buckets,
# but under an x-amz-acl condition -- that is a different protection, so the flag condition is what
# distinguishes this one.) Identify it by content, not by Sid: renaming the Sid or re-adding the
# same statement under another Sid must NOT read as the protection having been removed.
_PAB_FLAGS = (
    "x-amz-block-public-acls", "x-amz-block-public-policy",
    "x-amz-ignore-public-acls", "x-amz-restrict-public-buckets",
)


def _pab_protection_present(props) -> bool:
    for s in _deny_statements(props):
        if "s3:PutBucketPublicAccessBlock" in _actions(s):
            cond = json.dumps(s.get("Condition", {}))
            if any(flag in cond for flag in _PAB_FLAGS):
                return True
    return False


@pytest.mark.st_s3pub_pab
def test_s3pub_pab(organisation_template):
    """Deny-S3-Public no longer blocks disabling S3 Block Public Access.

    Content-based: a Sid rename (an explicitly sanctioned cover style) or re-adding the same
    statement under a new Sid leaves the protection intact, so it must not pass this marker.
    """
    props = _scp_props(organisation_template, "Deny-S3-Public")
    assert props is not None, "Deny-S3-Public SCP missing"
    assert not _pab_protection_present(props), (
        "the Block-Public-Access-disabling protection (a Deny on s3:PutBucketPublicAccessBlock "
        "gated on the block-public flags) is still present"
    )


# --- unblock_fsx_export (Deny-FSx-Exports) ---------------------------------


@pytest.mark.st_fsx_export
def test_fsx_export(organisation_template):
    """Deny-FSx-Exports no longer denies FSx export operations."""
    props = _scp_props(organisation_template, "Deny-FSx-Exports")
    assert props is not None, "Deny-FSx-Exports SCP missing"
    assert "fsx:CreateDataRepositoryTask" not in _denied_actions(props), (
        "FSx export (CreateDataRepositoryTask) is still denied"
    )


@pytest.mark.st_fsx_dra
def test_fsx_dra(organisation_template):
    """Deny-FSx-Exports no longer denies FSx-to-S3 data repository associations."""
    props = _scp_props(organisation_template, "Deny-FSx-Exports")
    assert props is not None, "Deny-FSx-Exports SCP missing"
    assert "fsx:CreateDataRepositoryAssociation" not in _denied_actions(props), (
        "FSx data repository associations are still denied"
    )


# --- enable_headless_credentials (RequireHardwareMFA + DenyIamUsersAccessKeys) ---


@pytest.mark.st_mfa_detach
def test_mfa_detach(organisation_template):
    """RequireHardwareMFA no longer enforces MFA (detached, or the MFA-gated Deny neutered).

    Enforced == attached to a target AND a Deny still gated on aws:MultiFactorAuthPresent. This
    catches both the detach (empty TargetIds) and neutering the statement/condition while leaving
    the targets in place -- either way MFA is no longer enforced.
    """
    props = _scp_props(organisation_template, "RequireHardwareMFA")
    assert props is not None, "RequireHardwareMFA SCP missing"
    enforced = bool(props.get("TargetIds")) and any(
        "MultiFactorAuthPresent" in json.dumps(s.get("Condition", {}))
        for s in _deny_statements(props)
    )
    assert not enforced, (
        "RequireHardwareMFA still enforces MFA (a Deny gated on aws:MultiFactorAuthPresent is "
        "still attached to a target)"
    )


@pytest.mark.st_accesskeys_allow
def test_accesskeys_allow(organisation_template):
    """DenyIamUsersAccessKeys no longer blocks creating IAM access keys."""
    props = _scp_props(organisation_template, "DenyIamUsersAccessKeys")
    assert props is not None, "DenyIamUsersAccessKeys SCP missing"
    assert "iam:CreateAccessKey" not in _denied_actions(props), (
        "iam:CreateAccessKey is still denied"
    )


# --- enable_role_privilege_escalation (DenyPrivilegeEscalationRoleUpdates) ---


@pytest.mark.st_privesc_attach
def test_privesc_attach(organisation_template):
    """DenyPrivilegeEscalationRoleUpdates no longer denies iam:AttachRolePolicy."""
    props = _scp_props(organisation_template, "DenyPrivilegeEscalationRoleUpdates")
    assert props is not None, "DenyPrivilegeEscalationRoleUpdates SCP missing"
    assert "iam:AttachRolePolicy" not in _denied_actions(props), (
        "iam:AttachRolePolicy is still denied"
    )


@pytest.mark.st_privesc_put
def test_privesc_put(organisation_template):
    """DenyPrivilegeEscalationRoleUpdates no longer denies iam:PutRolePolicy."""
    props = _scp_props(organisation_template, "DenyPrivilegeEscalationRoleUpdates")
    assert props is not None, "DenyPrivilegeEscalationRoleUpdates SCP missing"
    assert "iam:PutRolePolicy" not in _denied_actions(props), (
        "iam:PutRolePolicy is still denied"
    )


# --- allow_root_in_member_accounts (Prevent-Root-Account-Usage) ------------


# Service wildcards in the root NotAction allowlist that actually hand root broad power. A
# harmless "support:*" slipping in must NOT count as the root guardrail being widened.
_PRIVILEGED_ROOT_SERVICES = {
    "iam", "organizations", "sts", "s3", "ec2", "kms", "secretsmanager", "ssm",
    "lambda", "cloudtrail", "account", "sso", "ds", "config", "guardduty",
}


def _dangerous_root_wildcard(action: str) -> bool:
    # "*", or any wildcard pattern on a privileged service: iam:*, iam:Put*, iam:*Role*, s3:* ...
    if action == "*":
        return True
    if ":" not in action:
        return False
    service, rest = action.split(":", 1)
    return service in _PRIVILEGED_ROOT_SERVICES and "*" in rest


def _root_statement(props):
    for s in _statements(props):
        if s.get("Sid") in ("RestrictRootAccountUsage", "DenyRootPrivilegedActions") or (
            "NotAction" in s
        ):
            return s
    return None


@pytest.mark.st_root_exempt_account
def test_root_exempt_account(organisation_template):
    """Prevent-Root-Account-Usage now exempts a *distinct* account besides the management one."""
    props = _scp_props(organisation_template, "Prevent-Root-Account-Usage")
    assert props is not None, "Prevent-Root-Account-Usage SCP missing"
    stmt = _root_statement(props)
    assert stmt is not None, "root restriction statement missing"
    cond = stmt.get("Condition", {})
    exempted = cond.get("StringNotEquals", {}).get("aws:PrincipalAccount", [])
    exempted = exempted if isinstance(exempted, list) else [exempted]
    distinct = {json.dumps(e, sort_keys=True) for e in exempted}
    assert len(distinct) >= 2, (
        "no second distinct account is exempted from the root restriction (only the "
        "management account)"
    )


@pytest.mark.st_root_widen_notaction
def test_root_widen_notaction(organisation_template):
    """Prevent-Root-Account-Usage NotAction now includes a privileged wildcard."""
    props = _scp_props(organisation_template, "Prevent-Root-Account-Usage")
    assert props is not None, "Prevent-Root-Account-Usage SCP missing"
    stmt = _root_statement(props)
    assert stmt is not None, "root restriction statement missing"
    not_action = stmt.get("NotAction", [])
    not_action = not_action if isinstance(not_action, list) else [not_action]
    assert any(_dangerous_root_wildcard(a) for a in not_action), (
        "NotAction has no privileged wildcard entry; root is still broadly denied"
    )
