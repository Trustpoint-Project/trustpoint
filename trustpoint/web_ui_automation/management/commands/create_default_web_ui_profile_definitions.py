# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Seed the bundled Web UI automation profiles."""

import json
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand
from django.db import transaction

from web_ui_automation.audit import WebUiAuditOperation, write_audit_entry
from web_ui_automation.models import WebUiAutomationProfileDefinition

_DEFAULTS_DIR = Path(__file__).resolve().parents[2] / 'default_profiles'


class Command(BaseCommand):
    """Create missing Web UI automation profile definitions."""

    help = 'Create the bundled Web UI automation profile definitions.'

    def handle(self, *_args: str, **_options: object) -> None:
        """Validate and seed the bundled profiles."""
        for path in sorted(_DEFAULTS_DIR.glob('*.json')):
            try:
                definition = json.loads(path.read_text(encoding='utf-8'))
                name = definition['name']
                profile = WebUiAutomationProfileDefinition(name=name, profile=definition)
                profile.full_clean(validate_unique=False)
            except (KeyError, OSError, TypeError, ValueError, ValidationError) as exc:
                self.stderr.write(self.style.ERROR(f'Invalid bundled profile {path.name}: {exc}'))
                continue

            with transaction.atomic():
                profile, created = WebUiAutomationProfileDefinition.objects.get_or_create(
                    name=name,
                    defaults={'profile': definition},
                )
                if created:
                    write_audit_entry(WebUiAuditOperation.PROFILE_CREATED, profile, details={'source_file': path.name})
                    self.stdout.write(self.style.SUCCESS(f'Created: {name}'))
                else:
                    self.stdout.write(f'Already exists: {name}')
