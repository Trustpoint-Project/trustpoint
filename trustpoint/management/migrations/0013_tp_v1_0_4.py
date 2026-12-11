# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Add Web UI automation to eligible, unrestricted security configurations."""

from django.db import migrations

WEB_UI_PROTOCOL = 128
PREVIOUS_DEFAULT_PROTOCOLS = {1, 4, 16, 32, 64}


def add_web_ui_protocol(apps, schema_editor):
    """Backfill the protocol where the stored allowlist matches the old defaults."""
    security_config = apps.get_model('management', 'SecurityConfig')
    for config in security_config.objects.using(schema_editor.connection.alias).filter(
        security_mode__in=['0', '1', '2']
    ):
        permitted = config.permitted_no_onboarding_pki_protocols or []
        if set(permitted) != PREVIOUS_DEFAULT_PROTOCOLS:
            continue
        config.permitted_no_onboarding_pki_protocols = [*permitted, WEB_UI_PROTOCOL]
        config.save(update_fields=['permitted_no_onboarding_pki_protocols'])


class Migration(migrations.Migration):
    """Enable Web UI automation on installations that predate the protocol."""

    dependencies = [
        ('management', '0012_tp_v1_0_4'),
    ]

    operations = [
        migrations.RunPython(add_web_ui_protocol, migrations.RunPython.noop),
    ]
