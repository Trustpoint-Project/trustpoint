# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Test the provider-neutral OIDC lifecycle interface."""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from django.contrib.auth.models import Group
from django.urls import reverse
from django.utils import timezone

from management.models import AuditLog, OidcAuthenticationConfig
from users.models import GroupProfile, OidcBrowserSession, TrustpointUser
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
    assert listing.json() == {'issuer': ISSUER, 'subjects': ['alice:id', 'bob:id']}
    with patch('users.oidc_lifecycle.SUBJECT_PAGE_SIZE', 1):
        first = client.get(url, secure=True, headers={'Authorization': f'Bearer {TOKEN}'}).json()
        assert first == {'issuer': ISSUER, 'subjects': ['alice:id'], 'next_after': 'alice:id'}
        second = client.get(
            url,
            {'after': first['next_after']},
            secure=True,
            headers={'Authorization': f'Bearer {TOKEN}'},
        ).json()
        assert second == {'issuer': ISSUER, 'subjects': ['bob:id']}
    insecure = client.get(url, headers={'Authorization': f'Bearer {TOKEN}'})
    assert insecure.status_code == HTTPStatus.FORBIDDEN
    payload = {'issuer': ISSUER, 'sub': 'alice:id', 'observed_at': timezone.now().isoformat(), 'active': True}
    response = client.post(
        url,
        payload | update,
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {authorization}'},
    )
    assert response.status_code == status
    user.refresh_from_db()
    expected_disabled = status == HTTPStatus.NO_CONTENT and update.get('active') is False
    assert user.is_active is not expected_disabled
    assert user.role_id == role.pk
    assert OidcBrowserSession.objects.filter(user=user).exists() is not revoked
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.USER_DISABLED).exists() is expected_disabled
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED).exists() is (
        revoked and not expected_disabled
    )
    if expected_disabled:
        assert user.api_token_version == 1
        entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.USER_DISABLED)
        assert entry.details['enabled'] is False


@pytest.mark.django_db
@pytest.mark.parametrize('first_update', [{}, {'groups': ['operators']}])
def test_lifecycle_ignores_an_older_observation_after_a_newer_unchanged_one(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
    first_update: dict[str, object],
) -> None:
    """A newer no-change observation must still block an older role change."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    admin, _created = Group.objects.get_or_create(name='Admin')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'operators': operator.name, 'admins': admin.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='alice',
        role=operator,
        oidc_issuer=ISSUER,
        oidc_subject='alice:id',
    )
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now(), role=operator)
    url = reverse('users:oidc_lifecycle')
    newer = timezone.now()
    older = newer - timedelta(seconds=30)
    payload = {'issuer': ISSUER, 'sub': 'alice:id', 'active': True}

    first = client.post(
        url,
        payload | first_update | {'observed_at': newer.isoformat()},
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    second = client.post(
        url,
        payload | {'groups': ['admins'], 'observed_at': older.isoformat()},
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )

    assert first.status_code == HTTPStatus.NO_CONTENT
    assert second.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.role_id == operator.pk
    assert not AuditLog.objects.filter(operation_type=AuditLog.OperationType.USER_ROLE_CHANGED).exists()


@pytest.mark.django_db
def test_lifecycle_disablement_keeps_emergency_account_active(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Keep the designated local recovery account usable after provider disablement."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    settings.TRUSTPOINT_LOCAL_EMERGENCY_ACCOUNT = 'alice'
    config = OidcAuthenticationConfig.objects.create(enabled=True, issuer=ISSUER, client_id='trustpoint-web')
    user = TrustpointUser.objects.create_user(username='alice', oidc_issuer=ISSUER, oidc_subject='alice:id')
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now())
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'alice:id',
            'active': False,
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.is_active is True
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    assert not AuditLog.objects.filter(operation_type=AuditLog.OperationType.USER_DISABLED).exists()
    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED)
    assert entry.details['revoked_sessions'] == 1


@pytest.mark.django_db
def test_lifecycle_syncs_mapped_role_to_account(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Persist the connector-mapped role so stored REST and MCP entitlement follow it."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    auditor, _created = Group.objects.get_or_create(name='Security Auditor')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'operators': operator.name, 'auditors': auditor.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='alice',
        role=operator,
        oidc_issuer=ISSUER,
        oidc_subject='alice:id',
    )
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now(), role=operator)
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'alice:id',
            'active': True,
            'groups': ['auditors'],
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.role_id == auditor.pk
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.USER_ROLE_CHANGED)
    assert entry.details['role_before'] == operator.name
    assert entry.details['role_after'] == auditor.name
    assert entry.details['revoked_sessions'] == 1


@pytest.mark.django_db
def test_lifecycle_sync_deactivates_without_a_mapped_role(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Fail closed when sync is enabled and the reported groups grant no role."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'operators': operator.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='alice',
        role=operator,
        oidc_issuer=ISSUER,
        oidc_subject='alice:id',
    )
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now(), role=operator)
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'alice:id',
            'active': True,
            'groups': [],
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.is_active is False
    assert user.api_token_version == 1
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.USER_DISABLED).exists()


@pytest.mark.django_db
def test_lifecycle_role_sync_preserves_the_last_admin(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Refuse a connector demotion that would remove the last active administrator."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    admin, _created = Group.objects.get_or_create(name='Admin')
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'operators': operator.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='admin',
        role=admin,
        oidc_issuer=ISSUER,
        oidc_subject='admin:id',
    )
    authorize_browser_session(config, {'sub': 'admin:id'}, timezone.now(), role=admin)
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'admin:id',
            'active': True,
            'groups': ['operators'],
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.role_id == admin.pk
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    assert user.oidc_sessions_revoked_at is not None
    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.USER_ROLE_CHANGED)
    assert entry.details['blocked'] is True
    assert entry.details['role_before'] == admin.name
    assert entry.details['role_after'] == operator.name


@pytest.mark.django_db
def test_lifecycle_role_sync_preserves_last_admin_without_a_mapped_role(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Do not deactivate the last admin just because the connector reports no role."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    admin, _created = Group.objects.get_or_create(name='Admin')
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'operators': operator.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='admin',
        role=admin,
        oidc_issuer=ISSUER,
        oidc_subject='admin:id',
    )
    authorize_browser_session(config, {'sub': 'admin:id'}, timezone.now(), role=admin)
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'admin:id',
            'active': True,
            'groups': [],
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.is_active is True
    assert user.role_id == admin.pk
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    assert user.oidc_sessions_revoked_at is not None
    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.USER_ROLE_CHANGED)
    assert entry.details['blocked'] is True
    assert entry.details['role_after'] == ''


@pytest.mark.django_db
def test_lifecycle_sync_promotes_to_admin(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Persist a mapped Admin role and its stored superuser grant."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    admin, _created = Group.objects.get_or_create(name='Admin')
    GroupProfile.objects.update_or_create(
        group=admin,
        defaults={'grants_staff': True, 'grants_superuser': True},
    )
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'admins': admin.name, 'operators': operator.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='alice',
        role=operator,
        oidc_issuer=ISSUER,
        oidc_subject='alice:id',
    )
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now(), role=operator)
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'alice:id',
            'active': True,
            'groups': ['admins'],
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.role_id == admin.pk
    assert user.is_superuser is True
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.USER_ROLE_CHANGED)
    assert entry.details['role_after'] == admin.name


@pytest.mark.django_db
def test_lifecycle_role_sync_keeps_emergency_account_role(
    client: Client,
    settings: SettingsWrapper,
    tmp_path: Path,
) -> None:
    """Keep the local recovery account's stored role when the connector reports a lower role."""
    token_file = tmp_path / 'token'
    token_file.write_text(TOKEN, encoding='utf-8')
    settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE = str(token_file)
    settings.TRUSTPOINT_LOCAL_EMERGENCY_ACCOUNT = 'alice'
    admin, _created = Group.objects.get_or_create(name='Admin')
    operator, _created = Group.objects.get_or_create(name='Device Operator')
    config = OidcAuthenticationConfig.objects.create(
        enabled=True,
        issuer=ISSUER,
        client_id='trustpoint-web',
        groups_claim='groups',
        role_mapping={'operators': operator.name},
        sync_mapped_role=True,
    )
    user = TrustpointUser.objects.create_user(
        username='alice',
        role=admin,
        oidc_issuer=ISSUER,
        oidc_subject='alice:id',
    )
    TrustpointUser.objects.create_user(username='admin2', role=admin)
    authorize_browser_session(config, {'sub': 'alice:id'}, timezone.now(), role=admin)
    response = client.post(
        reverse('users:oidc_lifecycle'),
        {
            'issuer': ISSUER,
            'sub': 'alice:id',
            'active': True,
            'groups': ['operators'],
            'observed_at': timezone.now().isoformat(),
        },
        content_type='application/json',
        secure=True,
        headers={'Authorization': f'Bearer {TOKEN}'},
    )
    assert response.status_code == HTTPStatus.NO_CONTENT
    user.refresh_from_db()
    assert user.role_id == admin.pk
    assert not OidcBrowserSession.objects.filter(user=user).exists()
    assert user.oidc_sessions_revoked_at is not None
    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.USER_ROLE_CHANGED)
    assert entry.details['blocked'] is True
