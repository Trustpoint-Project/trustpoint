# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Add the CA certificate profile type and classify existing CA profiles."""

import json
from typing import Any

from django.db import migrations, models


def _profile_definition(profile_json: Any) -> dict[str, Any] | None:
    """Parse either storage format, skipping malformed legacy profiles."""
    if isinstance(profile_json, str):
        try:
            profile_json = json.loads(profile_json)
        except json.JSONDecodeError:
            return None
    return profile_json if isinstance(profile_json, dict) else None


def _issues_ca(definition: dict[str, Any]) -> bool:
    """Match the Basic Constraints aliases and boolean values accepted by the profile parser."""
    extensions = definition.get('ext', definition.get('extensions'))
    if not isinstance(extensions, dict):
        return False

    # The parser uses the first present alias, including when its value is null.
    aliases = ('basic_constraints', '2.5.29.19', 'basicConstraints', 'bc')
    constraints = next((extensions[key] for key in aliases if key in extensions), None)
    if not isinstance(constraints, dict):
        return False

    ca = constraints.get('ca')
    return ca == 1 or (isinstance(ca, str) and ca.lower() in {'1', 'on', 't', 'true', 'y', 'yes'})


def _save_credential_type(profile: Any, credential_type: str, definition: dict[str, Any] | None) -> None:
    """Keep the credential type column and JSON in sync while preserving storage format."""
    profile.credential_type = credential_type
    if definition is not None:
        definition['credential_type'] = credential_type
        profile.profile_json = json.dumps(definition) if isinstance(profile.profile_json, str) else definition
    profile.save(update_fields=['credential_type', 'profile_json'])


def mark_ca_profiles(apps: Any, schema_editor: Any) -> None:
    """Classify profiles that issue CA certificates as the new CA type."""
    profiles = apps.get_model('pki', 'CertificateProfileModel').objects.using(schema_editor.connection.alias)
    for profile in profiles.all():
        definition = _profile_definition(profile.profile_json)
        if definition is not None and _issues_ca(definition):
            _save_credential_type(profile, 'ca', definition)


def unmark_ca_profiles(apps: Any, schema_editor: Any) -> None:
    """Convert CA profiles to the application type supported by the older schema."""
    profiles = apps.get_model('pki', 'CertificateProfileModel').objects.using(schema_editor.connection.alias)
    for profile in profiles.filter(credential_type='ca'):
        _save_credential_type(profile, 'application', _profile_definition(profile.profile_json))


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0004_tp_v1_0_2'),
    ]

    operations = [
        migrations.AlterField(
            model_name='certificateprofilemodel',
            name='credential_type',
            field=models.CharField(
                choices=[
                    ('application', 'Application Credential'),
                    ('domain', 'Domain Credential'),
                    ('traceability_credential', 'Traceability Credential'),
                    ('ca', 'CA Certificate'),
                ],
                default='application',
                max_length=32,
            ),
        ),
        migrations.RunPython(
            code=mark_ca_profiles,
            reverse_code=unmark_ca_profiles,
        ),
    ]
