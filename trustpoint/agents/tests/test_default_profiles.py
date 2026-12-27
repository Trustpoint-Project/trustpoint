# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Default agent profile definitions are seeded from repository JSON files."""

from io import StringIO

import pytest
from django.core.management import call_command

from agents.models import AgentProfileDefinition

pytestmark = pytest.mark.django_db


def test_create_default_agent_profiles_seeds_repository_defaults() -> None:
    """The startup seed creates all shipped profiles and is idempotent."""
    call_command('create_default_agent_profile_definitions', stdout=StringIO())

    names = set(AgentProfileDefinition.objects.values_list('name', flat=True))
    assert {
        'Agent Setup',
        'Domain Credential Update',
        'OPC UA Application Credential',
        'TLS Webserver Certificate',
    } <= names
    count = AgentProfileDefinition.objects.count()

    output = StringIO()
    call_command('create_default_agent_profile_definitions', stdout=output)
    assert AgentProfileDefinition.objects.count() == count
    assert 'Already existed' in output.getvalue()
