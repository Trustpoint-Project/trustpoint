# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Forms used by the Workflow 2 definition editor."""

from __future__ import annotations

from django import forms
from django.utils.translation import gettext_lazy as _

from workflows2.limits import MAX_WORKFLOW_YAML_BYTES


class Workflow2DefinitionForm(forms.Form):
    """Edit one Workflow 2 definition as YAML plus enabled metadata."""

    enabled = forms.BooleanField(
        required=False,
        initial=True,
        label=_('Enabled'),
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )
    yaml_text = forms.CharField(
        required=True,
        label=_('YAML'),
        widget=forms.Textarea(
            attrs={
                'class': 'form-control font-monospace',
                'rows': 26,
                'spellcheck': 'false',
            }
        ),
        help_text=_('YAML workflow definition.'),
    )

    def clean_yaml_text(self) -> str:
        """Reject a definition that is larger than the preview endpoint accepts."""
        value = str(self.cleaned_data['yaml_text'])
        if len(value.encode('utf-8')) > MAX_WORKFLOW_YAML_BYTES:
            raise forms.ValidationError(
                _('The YAML workflow definition must not exceed %(limit)d KiB.')
                % {'limit': MAX_WORKFLOW_YAML_BYTES // 1024}
            )
        return value
