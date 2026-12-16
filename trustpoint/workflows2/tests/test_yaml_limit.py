# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Workflow YAML size limits shared by the editor and API."""

from workflows2.forms import Workflow2DefinitionForm
from workflows2.limits import MAX_WORKFLOW_YAML_BYTES


def test_definition_form_rejects_oversized_yaml() -> None:
    """The save form enforces the same limit as the graph preview."""
    form = Workflow2DefinitionForm(data={'enabled': True, 'yaml_text': 'x' * (MAX_WORKFLOW_YAML_BYTES + 1)})

    assert not form.is_valid()
    assert 'yaml_text' in form.errors
