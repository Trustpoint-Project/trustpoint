# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Encrypt the bootstrap-stored operational database password."""

from typing import Any

import setup_wizard.models
from django.db import migrations

from setup_wizard.bootstrap_secret import decrypt_bootstrap_secret, encrypt_bootstrap_secret


def encrypt_existing_passwords(apps: Any, schema_editor: Any) -> None:
    """Encrypt existing non-empty plaintext passwords in the bootstrap database."""
    config_model = apps.get_model('setup_wizard', 'SetupWizardConfigModel')
    db_alias = schema_editor.connection.alias
    table = config_model._meta.db_table  # noqa: SLF001 - migration table name.
    for config in config_model.objects.using(db_alias).exclude(operational_db_password=''):
        value = config.operational_db_password
        encrypted = encrypt_bootstrap_secret(value)
        if encrypted != value:
            schema_editor.execute(
                f'UPDATE {table} SET operational_db_password = %s WHERE id = %s',
                [encrypted, config.pk],
            )


def decrypt_existing_passwords(apps: Any, schema_editor: Any) -> None:
    """Restore plaintext passwords when reversing the migration."""
    config_model = apps.get_model('setup_wizard', 'SetupWizardConfigModel')
    db_alias = schema_editor.connection.alias
    table = config_model._meta.db_table  # noqa: SLF001 - migration table name.
    for config in config_model.objects.using(db_alias).exclude(operational_db_password=''):
        value = decrypt_bootstrap_secret(config.operational_db_password)
        schema_editor.execute(
            f'UPDATE {table} SET operational_db_password = %s WHERE id = %s',
            [value, config.pk],
        )


class Migration(migrations.Migration):

    dependencies = [
        ('setup_wizard', '0002_tp_v1_0_4'),
    ]

    operations = [
        migrations.AlterField(
            model_name='setupwizardconfigmodel',
            name='operational_db_password',
            field=setup_wizard.models.EncryptedBootstrapSecretField(
                blank=True, default='', help_text='Operational PostgreSQL password.'
            ),
        ),
        migrations.RunPython(encrypt_existing_passwords, decrypt_existing_passwords),
    ]
