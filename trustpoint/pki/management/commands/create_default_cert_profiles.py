# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django management command for creating default certificate profiles."""

from __future__ import annotations

import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from pydantic import ValidationError

from pki.models.cert_profile import CertificateProfileModel
from pki.util.cert_profile import CertProfileModel as CertProfilePydanticModel


class Command(BaseCommand):
    """Creates default certificate profiles from JSON files in ../default_certificate_profiles."""

    help = 'Creates default certificate profiles.'

    def handle(self, *_args: tuple[str], **_kwargs: dict[str, str]) -> None:
        """Creates default certificate profiles."""
        default_profiles_path = Path(__file__).parent.parent.parent / 'default_certificate_profiles'
        self.stdout.write(f'Loading default certificate profiles from: {default_profiles_path}')
        profile_files = default_profiles_path.glob('*.json')

        failures = 0
        for profile_file in profile_files:
            unique_name = profile_file.stem
            with profile_file.open('r', encoding='utf-8') as f:
                profile_json = f.read()

            # Check if valid JSON Profile
            try:
                profile_dict = json.loads(profile_json)
                CertProfilePydanticModel.model_validate(profile_dict)
                display_name = profile_dict.get('display_name', '')
                credential_type = profile_dict.get('credential_type', 'application')
            except (ValidationError, ValueError) as e:
                failures += 1
                self.stderr.write(f'Invalid JSON certificate profile in {profile_file}: {e}')
                continue

            # Set is_default based on profile name
            is_default = unique_name not in {
                'issuing_ca',
                'user_client',
                'margo_wfm',
                'margo_wfm_client',
                'spiffe_x509_svid',
            }

            defaults = {
                'profile_json': profile_json,
                'is_default': is_default,
                'display_name': display_name,
                'credential_type': credential_type,
            }
            _obj, created = CertificateProfileModel.objects.get_or_create(
                unique_name=unique_name,
                defaults=defaults,
            )

            if created:
                self.stdout.write(self.style.SUCCESS(f'Created certificate profile: {unique_name}'))
            else:
                self.stdout.write(f'Certificate profile already exists: {unique_name}')

        if failures:
            msg = f'Could not load {failures} default certificate profile(s).'
            raise CommandError(msg)
