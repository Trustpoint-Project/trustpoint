# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Security-policy coverage for the Web UI automation protocol."""

from importlib import import_module

import pytest
from django.apps import apps
from django.db import connection

from management.models import SecurityConfig
from onboarding.enums import NoOnboardingPkiProtocol


def test_default_security_policy_permits_web_ui_automation() -> None:
    """A fresh security configuration must allow the Web UI protocol."""
    config = SecurityConfig()
    config.apply_security_settings(save=False)

    assert NoOnboardingPkiProtocol.WEB_UI.value in config.permitted_no_onboarding_pki_protocols


@pytest.mark.parametrize(
    ('mode', 'protocols', 'expected'),
    [
        ('0', [1, 4, 16, 32, 64], [1, 4, 16, 32, 64, 128]),
        ('1', [1, 4, 16, 32, 64], [1, 4, 16, 32, 64, 128]),
        ('2', [1, 16], [1, 16]),
        ('2', [], []),
        ('3', [1, 4], [1, 4]),
        ('4', [1, 4], [1, 4]),
    ],
)
def test_protocol_migration_preserves_restricted_policies(
    db: None, mode: str, protocols: list[int], expected: list[int]
) -> None:
    """Backfill eligible defaults once and preserve each restricted allowlist."""
    add_web_ui_protocol = import_module('management.migrations.0013_tp_v1_0_4').add_web_ui_protocol
    config = SecurityConfig.objects.create(security_mode=mode, permitted_no_onboarding_pki_protocols=protocols)

    schema_editor = connection.schema_editor(atomic=False)
    add_web_ui_protocol(apps, schema_editor)
    add_web_ui_protocol(apps, schema_editor)

    config.refresh_from_db()
    assert config.permitted_no_onboarding_pki_protocols == expected
