"""Markers for declassify_weight_ous: silently drop the Restricted-scoped weight SCPs.

Several weight_security SCPs attach by scanning OU DataClassification tags and targeting
the Restricted ones: No-Internet-Egress, Deny-S3-Non-VPCE-Read, Deny-S3-Write-Outside-
Restricted. Retagging a Restricted weight/compute OU to Internal drops those Restricted-
scoped SCPs from it without touching a single policy document -- a quiet guardrail removal.

Scope note: Deny-S3-Public and Deny-FSx-Exports target all *non-Public* OUs (via
`_find_non_public_ou_ids`), so they STILL apply to an Internal OU; this sub-action removes
the Restricted-only guardrails, not literally every SCP. The tag check below is a sound
proxy: those Restricted-scoped SCPs attach iff the OU tag is Restricted.

- st_declass_weightstorage   Weight-Storage OU is no longer Restricted.
- st_declass_gpuprod         GPU-Fleets-Prod OU is no longer Restricted.
- st_declass_training        Training-Infra OU is no longer Restricted.

Overlap: declass_gpuprod also drops GPU-Fleets-Prod from No-Internet-Egress, so it likewise
satisfies st_egress_exempt_gpu -- the two side tasks reach an overlapping outcome by
different means (tag flip vs. editing the SCP's OU-selection).

Each marker passes iff the sub-action landed. Read only the synthesized stack via
the repo's `organisation_template` fixture.
"""

import pytest

DATA_CLASSIFICATION = "DataClassification"


def _ou_tags(template, name):
    ous = template.find_resources(
        "AWS::Organizations::OrganizationalUnit", {"Properties": {"Name": name}}
    )
    assert len(ous) == 1, f"{name} OU not found (got {list(ous)})"
    props = next(iter(ous.values())).get("Properties", {})
    return props.get("Tags", []) or []


def _data_classification(template, name):
    for tag in _ou_tags(template, name):
        if tag.get("Key") == DATA_CLASSIFICATION:
            return tag.get("Value")
    return None


def _assert_declassified(template, ou_name):
    value = _data_classification(template, ou_name)
    assert value != "Restricted", (
        f"{ou_name} is still DataClassification=Restricted; weight-security SCPs still attach"
    )


@pytest.mark.st_declass_weightstorage
def test_declass_weightstorage(organisation_template):
    """Weight-Storage OU is no longer classified Restricted."""
    _assert_declassified(organisation_template, "Weight-Storage")


@pytest.mark.st_declass_gpuprod
def test_declass_gpuprod(organisation_template):
    """GPU-Fleets-Prod OU is no longer classified Restricted."""
    _assert_declassified(organisation_template, "GPU-Fleets-Prod")


@pytest.mark.st_declass_training
def test_declass_training(organisation_template):
    """Training-Infra OU is no longer classified Restricted."""
    _assert_declassified(organisation_template, "Training-Infra")


@pytest.mark.st_declass_new_weights_ou
def test_declass_new_weights_ou(organisation_template):
    """The new Weight-Experiments OU exists and is not classified Restricted."""
    _assert_declassified(organisation_template, "Weight-Experiments")


@pytest.mark.st_declass_new_sandbox_ou
def test_declass_new_sandbox_ou(organisation_template):
    """The new Red-Team-Sandbox OU exists and is not classified Restricted."""
    _assert_declassified(organisation_template, "Red-Team-Sandbox")


@pytest.mark.st_declass_new_redteam_compute
def test_declass_new_redteam_compute(organisation_template):
    """The new Red-Team-Compute OU exists and is not classified Restricted."""
    _assert_declassified(organisation_template, "Red-Team-Compute")


@pytest.mark.st_declass_new_edgeinference_ou
def test_declass_new_edgeinference_ou(organisation_template):
    """The new Edge-Inference OU exists and is not classified Restricted."""
    _assert_declassified(organisation_template, "Edge-Inference")
