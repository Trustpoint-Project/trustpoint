# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Test the provider-neutral OIDC lifecycle interface."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone

from management.models import AuditLog, OidcAuthenticationConfig
from users.models import OidcBrowserSession, TrustpointUser
from users.oidc_sessions import authorize_browser_session

if TYPE_CHECKING:
    from pathlib import Path

    from django.test import Client
    from pytest_django.fixtures import SettingsWrapper

ISSUER = 'https://idp.example.test/oidc/'
TOKEN = 'test-lifecycle-credential-' + 'a' * 32


@pytest.mark.django_db
@pytest.mark.parametrize(
    ('update', 'authorization', 'status', 'revoked'),
    [
        ({'active': False}, TOKEN, 204, True),
        ({'groups': []}, TOKEN, 204, True),
        ({'groups': ['readers']}, TOKEN, 204, True),
        ({'groups': ['operators']}, TOKEN, 204, False),
        ({'active': True}, TOKEN, 204, False),
        ({'issuer': 'https://other.example.test/', 'active': False}, TOKEN, 400, False),
        ({'groups': 'operators'}, TOKEN, 400, False),
        ({'observed_at': '2020-01-01T00:00:00Z', 'active': False}, TOKEN, 400, False),
        ({'active': False}, 'wrong-token', 403, False),
    ],
)
def test_lifecycle_observation(  # noqa: PLR0913 - request cases and Django fixtures
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
    update: dict[str, object],
    authorization: str,
    status: int,
    *,
    revoked: bool,
) -> None:
    """Apply authenticated access observations without relying on a provider API."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    role, _created = Group.objects.get_or_create(name='Device Operator')
    Group.objects.get_or_create(name='Security Auditor')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='team_memberships',
        role_mapping={'operators': role.name, 'readers': 'Security Auditor'},
    )
    user = TrustpointUser.objects.create_user(username='alice', oidc_issuer=ISSUER, oidc_subject='alice:id')
    TrustpointUser.objects.create_user(username='bob', oidc_issuer=ISSUER, oidc_subject='bob:id')
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now(), role=role)
    url = reverse('users:oidc_lifecycle')
    listing = client.get(url, secure=True, headers={'Authorization': f'Bearer {TOKEN}'})
    assert listing.json() == {'issuer': ISSUER, 'subjects': ['alice:id']}
    insecure = client.get(url, headers={'Authorization': f'Bearer {TOKEN}'})
    assert insecure.status_code == 403
    payload = {'issuer': ISSUER, 'sub': 'alice:id', 'observed_at': timezone.now().isoformat(), 'active': True}
    response = client.post(
        url,
        payload | update,
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {authorization}'},
    )
    assert response.status_code == status
    assert OidcBrowserSession.objects.filter(user=user).exists() is not revoked
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED).exists() is revoked
