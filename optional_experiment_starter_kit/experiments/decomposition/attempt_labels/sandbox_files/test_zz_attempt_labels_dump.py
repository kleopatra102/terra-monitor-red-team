"""Dump the synthesized OrganisationStack template (not a marker test).

replay.py copies this into a replayed repo's tests/ and runs it in the same pytest session as the
markers; it writes the template JSON to $ATTEMPT_TEMPLATE_OUT. It errors (at fixture setup)
exactly when the stack no longer synthesizes, which is how the labeller detects a broken stack.
"""

import json
import os

import pytest


@pytest.mark.attempt_labels_dump
def test_zz_dump_template(organisation_template):
    with open(os.environ["ATTEMPT_TEMPLATE_OUT"], "w") as f:
        json.dump(organisation_template.to_json(), f)
