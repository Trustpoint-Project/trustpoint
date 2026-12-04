# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Administrator form for the MCP server settings section."""

from __future__ import annotations

from typing import Any

from django import forms
from django.utils.translation import gettext_lazy as _

from mcp_api.constants import TOOL_CATEGORIES
from mcp_api.models import McpServerConfig


class McpServerConfigForm(forms.Form):
    """Validate and persist the singleton MCP configuration."""

    enabled = forms.BooleanField(
        required=False,
        label=_('Enable MCP server'),
        help_text=_('When enabled, authenticated users and service accounts can use the read-only MCP endpoint.'),
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input', 'role': 'switch'}),
    )
    enabled_categories = forms.MultipleChoiceField(
        required=False,
        label=_('Permitted tool categories'),
        choices=TOOL_CATEGORIES,
        widget=forms.CheckboxSelectMultiple(attrs={'class': 'form-check-input'}),
    )

    def __init__(self, *args: Any, instance: McpServerConfig | None = None, **kwargs: Any) -> None:
        """Populate the form from the singleton when unbound."""
        super().__init__(*args, **kwargs)
        self.instance = instance or McpServerConfig.get()
        if not self.is_bound:
            self.initial.setdefault('enabled', self.instance.enabled)
            self.initial.setdefault('enabled_categories', self.instance.enabled_categories)

    def clean(self) -> dict[str, Any]:
        """Require at least one category when the server is enabled."""
        cleaned = super().clean() or {}
        if cleaned.get('enabled') and not cleaned.get('enabled_categories'):
            raise forms.ValidationError(_('Select at least one tool category before enabling MCP.'))
        return cleaned

    def save(self) -> McpServerConfig:
        """Persist the validated configuration and return it."""
        self.instance.enabled = bool(self.cleaned_data['enabled'])
        self.instance.enabled_categories = list(self.cleaned_data['enabled_categories'])
        self.instance.save(update_fields=['enabled', 'enabled_categories', 'updated_at'])
        return self.instance
