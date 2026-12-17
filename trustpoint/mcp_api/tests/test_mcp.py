# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the MCP protocol, OAuth interoperability, and authorization."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import timedelta
from typing import Any, cast
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import Group, Permission
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from management.models import (
    AuditLog,
    NotificationMessageModel,
    NotificationModel,
    NotificationStatus,
    OidcAuthenticationConfig,
    PasswordPolicy,
)
from mcp_api.constants import MAX_REQUEST_BYTES
from mcp_api.models import McpOAuthClient, McpServerConfig, McpUserRevocation
from mcp_api.revocation import is_token_revoked
from mcp_api.tools.system import MAX_AUDIT_DETAILS_CHARS, get_pki_overview
from pki.models import (
    CaModel,
    CertificateModel,
    CrlModel,
    RevokedCertificateModel,
    TruststoreModel,
    TruststoreOrderModel,
)
from users.models import BuiltinRole, GroupProfile, ServiceAccountCredential, TrustpointUser
from users.permissions import AppPermissions
from workflows2.models import Workflow2Definition, Workflow2Instance, Workflow2Run

RESOURCE = 'https://testserver/mcp'
ISSUER = 'https://testserver'
TEST_WORKFLOW_STEP_COUNT = 2
TEST_CRL_NUMBER = 10


@pytest.fixture(autouse=True)
def mcp_settings(settings: Any, tmp_path: Any) -> None:
    """Use a deterministic deployment URL independent of the developer host."""
    settings.CACHES = {'default': {**settings.CACHES['default'], 'LOCATION': str(tmp_path / 'mcp-cache')}}
    settings.TRUSTPOINT_MCP_RESOURCE_URL = RESOURCE
    settings.TRUSTPOINT_OAUTH_ISSUER = ISSUER
    settings.TRUSTPOINT_MCP_RATE_PER_MINUTE = 1000
    settings.TRUSTPOINT_MCP_AUTH_FAILURE_RATE_PER_MINUTE = 1000


@pytest.fixture
def enabled_config() -> McpServerConfig:
    """Enable MCP for protocol tests."""
    config = McpServerConfig.get()
    config.enabled = True
    config.save()
    return config


def _role(name: str, codenames: set[str]) -> Group:
    group, _ = Group.objects.get_or_create(name=name)
    group.permissions.set(Permission.objects.filter(content_type__model='apppermission', codename__in=codenames))
    return group


def _service_account(codenames: set[str]) -> tuple[TrustpointUser, str, str]:
    role = _role('MCP Test Role', {'access_mcp', *codenames})
    user = TrustpointUser.objects.create_user(
        username='mcp-service',
        password=None,
        account_type=TrustpointUser.AccountType.SERVICE,
        role=role,
    )
    user.set_unusable_password()
    user.save()
    client_id = ServiceAccountCredential.generate_client_id()
    secret = ServiceAccountCredential.generate_secret()
    ServiceAccountCredential.objects.create(
        service_account=user,
        client_id=client_id,
        hashed_secret=make_password(secret, hasher='unsalted_sha256'),
    )
    return user, client_id, secret


def _token(
    client: Any,
    client_id: str,
    secret: str,
    *,
    resource: str | None = RESOURCE,
    form: bool = False,
) -> str:
    data = {'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': secret}
    if resource is not None:
        data['resource'] = resource
    if form:
        response = client.post(
            reverse('token_obtain_pair'),
            urlencode(data),
            content_type='application/x-www-form-urlencoded',
        )
    else:
        response = client.post(reverse('token_obtain_pair'), data, content_type='application/json')
    assert response.status_code == 200, response.content
    body = response.json()
    return body.get('access_token') or body['access']


def _mcp(client: Any, token: str, payload: object, **extra: Any) -> Any:
    return client.post(
        '/mcp',
        data=json.dumps(payload),
        content_type='application/json',
        HTTP_AUTHORIZATION=f'Bearer {token}',
        **extra,
    )


def _human(codenames: set[str], *, with_mcp: bool = True) -> TrustpointUser:
    """Create a human account whose role grants MCP access and the given permissions."""
    role = _role(
        f'Human MCP Role {secrets.token_hex(4)}',
        ({'access_mcp'} if with_mcp else set()) | codenames,
    )
    return TrustpointUser.objects.create_user(
        username=f'mcp-human-{secrets.token_hex(4)}',
        password='pw',
        account_type=TrustpointUser.AccountType.HUMAN,
        role=role,
    )


def _pkce() -> tuple[str, str]:
    """Return a PKCE verifier and its S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return verifier, challenge


def _register_client(client: Any, redirect_uri: str = 'http://127.0.0.1:19876/callback') -> dict[str, Any]:
    response = client.post(
        '/.well-known/oauth-registration',
        data=json.dumps({'client_name': 'OpenCode', 'redirect_uris': [redirect_uri]}),
        content_type='application/json',
    )
    assert response.status_code == 201, response.content
    return response.json()


REDIRECT_URI = 'http://127.0.0.1:19876/callback'


def _authorization_params(client_id: str, challenge: str) -> dict[str, str]:
    return {
        'response_type': 'code',
        'client_id': client_id,
        'redirect_uri': REDIRECT_URI,
        'state': 'state-1',
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
        'resource': RESOURCE,
    }


def _exchange(client: Any, code: str, client_id: str, verifier: str) -> Any:
    return client.post(
        reverse('token_obtain_pair'),
        urlencode(
            {
                'grant_type': 'authorization_code',
                'code': code,
                'client_id': client_id,
                'redirect_uri': REDIRECT_URI,
                'code_verifier': verifier,
                'resource': RESOURCE,
            }
        ),
        content_type='application/x-www-form-urlencoded',
    )


def _refresh(client: Any, refresh_token: str) -> Any:
    return client.post(
        reverse('token_obtain_pair'),
        urlencode({'grant_type': 'refresh_token', 'refresh_token': refresh_token}),
        content_type='application/x-www-form-urlencoded',
    )


def _approve(client: Any, params: dict[str, str]) -> str:
    response = client.post('/oauth/authorize', {**params, 'decision': 'allow'})
    assert response.status_code == 302, response.content
    location = response['Location']
    assert location.startswith(REDIRECT_URI)
    query = parse_qs(urlsplit(location).query)
    assert query['state'] == ['state-1']
    return query['code'][0]


def test_disabled_by_default_and_endpoint_returns_404(client: Any) -> None:
    assert McpServerConfig.get().enabled is False
    response = client.post('/mcp', data='{}', content_type='application/json')
    assert response.status_code == 404
    assert client.get('/.well-known/oauth-protected-resource/mcp').status_code == 404


def test_admin_can_enable_mcp_through_settings(client: Any) -> None:
    admin_role, _ = Group.objects.get_or_create(name=BuiltinRole.ADMIN.value)
    GroupProfile.objects.update_or_create(
        group=admin_role,
        defaults={'grants_staff': True, 'grants_superuser': True},
    )
    admin = TrustpointUser.objects.create_superuser(username='mcp-admin', password='pw', role=admin_role)
    client.force_login(admin)
    assert b'MCP enabled' not in client.get(reverse('management:settings')).content

    response = client.post(
        reverse('management:settings'),
        {'form_name': 'mcp_server', 'enabled': 'on', 'enabled_categories': ['certificates', 'system']},
    )
    assert response.status_code == 302

    settings_page = client.get(reverse('management:settings'))
    assert b'MCP enabled' in settings_page.content
    assert b'Interactive clients' in settings_page.content
    config = McpServerConfig.get()
    assert config.enabled is True
    assert set(config.enabled_categories) == {'certificates', 'system'}
    assert AuditLog.objects.filter(
        operation_type=AuditLog.OperationType.MCP_SERVER_ENABLED,
        details__event='mcp.server.enabled',
    ).exists()


def test_non_admin_system_administrator_cannot_enable_mcp(client: Any) -> None:
    role = _role(BuiltinRole.SYSTEM_ADMIN.value, {'manage_system_configuration'})
    user = TrustpointUser.objects.create_user(username='system-admin', password='pw', role=role)
    client.force_login(user)

    response = client.post(
        reverse('management:settings'),
        {'form_name': 'mcp_server', 'enabled': 'on', 'enabled_categories': ['certificates']},
    )
    assert response.status_code == 403
    assert McpServerConfig.get().enabled is False


def test_admin_check_follows_the_mapped_role() -> None:
    """A mapped single sign-on role replaces the stored role for the MCP admin check."""
    from mcp_api.auth import is_admin_user  # noqa: PLC0415

    admin_role = _role(BuiltinRole.ADMIN.value, set())
    system_admin = _role(BuiltinRole.SYSTEM_ADMIN.value, set())
    user = TrustpointUser.objects.create_user(username='mapped-admin', password='pw', role=admin_role)
    assert is_admin_user(user) is True

    user.apply_oidc_role(system_admin)
    assert is_admin_user(user) is False

    user = TrustpointUser.objects.create_user(username='mapped-second-admin', password='pw')
    user.apply_oidc_role(admin_role)
    assert is_admin_user(user) is True


def test_mapped_role_cannot_grant_mcp_access() -> None:
    """MCP tokens recheck the stored role, so consent must require access there too."""
    from mcp_api.auth import human_mcp_user  # noqa: PLC0415

    mcp_role = _role('MCP Mapped Access', {'access_mcp'})
    user = TrustpointUser.objects.create_user(username='mapped-mcp', password='pw')
    user.apply_oidc_role(mcp_role)

    assert user.has_perm(AppPermissions.ACCESS_MCP)
    assert human_mcp_user(user) is False


def test_password_policy_does_not_block_a_user_without_a_password() -> None:
    """An SSO-only account is not asked to rotate a local password it never had."""
    from mcp_api.auth import human_mcp_user  # noqa: PLC0415
    from users.oauth2_views import api_user_authentication_rule  # noqa: PLC0415

    PasswordPolicy.objects.update_or_create(pk=1, defaults={'password_expiry_days': 1})
    user = _human({'use_rest_api'})
    user.set_unusable_password()
    user.save(update_fields=['password'])
    TrustpointUser.objects.filter(pk=user.pk).update(
        date_joined=timezone.now() - timedelta(days=2),
        password_changed_at=None,
    )
    user.refresh_from_db()

    assert user.password_is_expired()
    assert human_mcp_user(user) is True
    assert api_user_authentication_rule(user) is True


def test_service_account_cannot_configure_mcp(client: Any) -> None:
    user, _client_id, _secret = _service_account(set())
    assert user.account_type == TrustpointUser.AccountType.SERVICE
    from mcp_api.auth import is_admin_user  # noqa: PLC0415

    assert is_admin_user(user) is False

    client.force_login(user)
    response = client.post(
        reverse('management:settings'),
        {'form_name': 'mcp_server', 'enabled': 'on', 'enabled_categories': ['certificates']},
    )
    assert response.status_code in {302, 403}
    assert McpServerConfig.get().enabled is False


def test_form_encoded_basic_token_and_discovery(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    response = client.post(
        reverse('token_obtain_pair'),
        urlencode({'grant_type': 'client_credentials', 'resource': RESOURCE}),
        content_type='application/x-www-form-urlencoded',
        HTTP_AUTHORIZATION=f'Basic {base64.b64encode(f"{client_id}:{secret}".encode()).decode()}',
    )
    assert response.status_code == 200, response.content
    body = response.json()
    assert body['token_type'] == 'Bearer'
    assert isinstance(body['expires_in'], int)
    decoded = AccessToken(body['access_token'])
    assert decoded['aud'] == RESOURCE
    assert decoded['tp_resource_type'] == 'mcp'
    assert decoded['iss'] == ISSUER

    post_response = client.post(
        reverse('token_obtain_pair'),
        urlencode(
            {
                'grant_type': 'client_credentials',
                'client_id': client_id,
                'client_secret': secret,
                'resource': RESOURCE,
            }
        ),
        content_type='application/x-www-form-urlencoded',
    )
    assert post_response.status_code == 200, post_response.content
    assert AccessToken(post_response.json()['access_token'])['aud'] == RESOURCE

    metadata = client.get('/.well-known/oauth-authorization-server').json()
    assert metadata['issuer'] == ISSUER
    assert set(metadata['grant_types_supported']) == {
        'authorization_code',
        'refresh_token',
        'client_credentials',
    }
    assert metadata['response_types_supported'] == ['code']
    assert metadata['code_challenge_methods_supported'] == ['S256']
    assert metadata['authorization_endpoint'].endswith('/oauth/authorize')
    assert metadata['registration_endpoint'].endswith('/.well-known/oauth-registration')
    assert set(metadata['token_endpoint_auth_methods_supported']) == {
        'none',
        'client_secret_basic',
        'client_secret_post',
    }
    protected = client.get('/.well-known/oauth-protected-resource/mcp').json()
    assert protected['resource'] == RESOURCE
    assert protected['authorization_servers'] == [ISSUER]


def test_resource_indicator_is_allowlisted(client: Any) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    response = client.post(
        reverse('token_obtain_pair'),
        {
            'grant_type': 'client_credentials',
            'client_id': client_id,
            'client_secret': secret,
            'resource': 'https://attacker.example/mcp',
        },
        content_type='application/json',
    )
    assert response.status_code == 400
    assert response.json()['error'] == 'invalid_target'


def test_legacy_json_token_still_works_for_rest_but_not_mcp(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates', 'view_metrics', 'use_rest_api'})
    token = _token(client, client_id, secret, resource=None)

    rest_response = client.get('/api/health/', HTTP_AUTHORIZATION=f'Bearer {token}')
    assert rest_response.status_code == 200

    mcp_response = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    assert mcp_response.status_code == 401


def test_mcp_token_is_rejected_by_rest_api(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates', 'view_metrics', 'use_rest_api'})
    token = _token(client, client_id, secret)
    response = client.get('/api/health/', HTTP_AUTHORIZATION=f'Bearer {token}')
    assert response.status_code == 401


def test_initialize_tools_list_and_call(client: Any, enabled_config: McpServerConfig) -> None:
    user, client_id, secret = _service_account({'issue_certificates'})
    assert enabled_config.enabled_categories
    assert user.has_perm(AppPermissions.ACCESS_MCP)
    assert user.has_perm(AppPermissions.ISSUE_CERTIFICATES)
    token = _token(client, client_id, secret)

    initialize = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'initialize',
            'params': {
                'protocolVersion': '2025-06-18',
                'capabilities': {},
                'clientInfo': {'name': 'pytest', 'version': '1'},
            },
        },
    )
    result = initialize.json()['result']
    assert result['protocolVersion'] == '2025-06-18'
    assert result['capabilities'] == {'tools': {'listChanged': False}}

    notification = _mcp(
        client,
        token,
        {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
    )
    assert notification.status_code == 202

    tools = _mcp(client, token, {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}).json()['result']['tools']
    names = {tool['name'] for tool in tools}
    assert 'list_certificates' in names
    assert 'list_devices' not in names
    assert all(tool['annotations']['readOnlyHint'] is True for tool in tools)

    called = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {'name': 'list_certificates', 'arguments': {'limit': 1}},
        },
    ).json()['result']
    assert called['isError'] is False
    assert called['structuredContent']['items'] == []
    assert AuditLog.objects.filter(
        operation_type=AuditLog.OperationType.MCP_TOOL_INVOKED,
        details__event='mcp.tool.call',
        details__outcome='success',
    ).exists()


def test_direct_call_to_unavailable_tool_is_denied(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    response = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'list_devices', 'arguments': {}},
        },
    )
    assert response.json()['error']['code'] == -32602
    assert 'Unknown or unavailable tool' in response.json()['error']['message']
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_TOOL_DENIED).exists()


def test_permission_removal_affects_existing_token(client: Any, enabled_config: McpServerConfig) -> None:
    user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    user.role.permissions.remove(Permission.objects.get(codename='access_mcp'))
    response = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    assert response.status_code == 403
    assert 'insufficient_scope' in response['WWW-Authenticate']


def test_disabling_mcp_blocks_existing_tokens(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    enabled_config.enabled = False
    enabled_config.save()
    response = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    assert response.status_code == 404


def test_disabling_mcp_blocks_new_tokens(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    enabled_config.enabled = False
    enabled_config.save()
    response = client.post(
        reverse('token_obtain_pair'),
        urlencode(
            {
                'grant_type': 'client_credentials',
                'client_id': client_id,
                'client_secret': secret,
                'resource': RESOURCE,
            }
        ),
        content_type='application/x-www-form-urlencoded',
    )
    assert response.status_code == 503
    assert response.json()['error'] == 'temporarily_unavailable'


def test_disabling_mcp_blocks_code_and_refresh_grants(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    params = _authorization_params(registered['client_id'], challenge)
    code = _approve(client, params)

    enabled_config.enabled = False
    enabled_config.save()
    blocked = _exchange(client, code, registered['client_id'], verifier)
    assert blocked.status_code == 503
    assert blocked.json()['error'] == 'temporarily_unavailable'

    # The gate runs before the code is consumed, so the same code works once MCP returns.
    enabled_config.enabled = True
    enabled_config.save()
    token_response = _exchange(client, code, registered['client_id'], verifier)
    assert token_response.status_code == 200, token_response.content
    refresh_token = token_response.json()['refresh_token']

    enabled_config.enabled = False
    enabled_config.save()
    blocked = _refresh(client, refresh_token)
    assert blocked.status_code == 503
    assert blocked.json()['error'] == 'temporarily_unavailable'

    enabled_config.enabled = True
    enabled_config.save()
    assert _refresh(client, refresh_token).status_code == 200


def test_disabling_mcp_keeps_rest_client_credentials(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'use_rest_api'})
    enabled_config.enabled = False
    enabled_config.save()
    response = client.post(
        reverse('token_obtain_pair'),
        {'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': secret},
        content_type='application/json',
    )
    assert response.status_code == 200, response.content
    assert response.json()['access']


def test_protocol_errors_and_origin_validation(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)

    assert _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'nope'}).json()['error']['code'] == -32601
    malformed = client.post(
        '/mcp',
        data='{bad',
        content_type='application/json',
        HTTP_AUTHORIZATION=f'Bearer {token}',
    )
    assert malformed.status_code == 400
    assert malformed.json()['error']['code'] == -32700
    wrong_origin = _mcp(
        client,
        token,
        {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
        HTTP_ORIGIN='https://attacker.example',
    )
    assert wrong_origin.status_code == 403

    oversized = client.post(
        '/mcp',
        data='x' * (MAX_REQUEST_BYTES + 1),
        content_type='application/json',
        HTTP_AUTHORIZATION=f'Bearer {token}',
    )
    assert oversized.status_code == 413

    invalid_arguments = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {'name': 'list_certificates', 'arguments': {'limit': 1000}},
        },
    ).json()
    assert invalid_arguments['error']['code'] == -32602

    capped = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 4,
            'method': 'tools/call',
            'params': {'name': 'list_certificates', 'arguments': {'offset': 10**9}},
        },
    ).json()
    assert capped['error']['code'] == -32602


def test_tool_argument_format_is_enforced(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'manage_workflows'})
    token = _token(client, client_id, secret)
    response = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'get_workflow_status', 'arguments': {'run_id': 'not-a-uuid'}},
        },
    )
    assert response.status_code == 200
    assert response.json()['error']['code'] == -32602


def test_json_parse_rejects_huge_numbers_and_non_finite_ids(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    headers = {'HTTP_AUTHORIZATION': f'Bearer {token}'}

    huge = '{"jsonrpc":"2.0","id":' + '9' * 5000 + ',"method":"ping"}'
    huge_response = client.post('/mcp', data=huge, content_type='application/json', **headers)
    assert huge_response.status_code == 400
    assert huge_response.json()['error']['code'] == -32700

    nan = '{"jsonrpc":"2.0","id":NaN,"method":"ping"}'
    nan_response = client.post('/mcp', data=nan, content_type='application/json', **headers)
    assert nan_response.status_code == 400
    assert nan_response.json()['error']['code'] == -32700


def test_missing_token_returns_www_authenticate(client: Any, enabled_config: McpServerConfig) -> None:
    response = client.post('/mcp', data='{}', content_type='application/json')
    assert response.status_code == 401
    assert 'resource_metadata=' in response['WWW-Authenticate']
    assert response['MCP-Protocol-Version'] == '2025-06-18'
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_AUTHENTICATION_FAILED).exists()


def test_disabled_tool_category_hides_and_blocks_tool(client: Any, enabled_config: McpServerConfig) -> None:
    enabled_config.enabled_categories = ['system']
    enabled_config.save()
    _user, client_id, secret = _service_account({'issue_certificates', 'view_metrics'})
    token = _token(client, client_id, secret)
    tools = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}).json()['result']['tools']
    assert 'list_certificates' not in {tool['name'] for tool in tools}
    denied = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'list_certificates', 'arguments': {}},
        },
    )
    assert denied.json()['error']['code'] == -32602


def test_all_read_only_tools_execute_on_empty_inventory(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account(
        {
            'issue_certificates',
            'manage_devices',
            'manage_domains',
            'manage_cas',
            'manage_workflows',
            'view_metrics',
        }
    )
    token = _token(client, client_id, secret)
    tools = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}).json()['result']['tools']
    assert {tool['name'] for tool in tools} == {
        'check_certificate_chain',
        'get_ca',
        'get_certificate',
        'get_crl_status',
        'get_device',
        'get_domain',
        'get_pki_overview',
        'get_server_capabilities',
        'get_system_health',
        'get_workflow_status',
        'list_cas',
        'list_certificates',
        'list_device_certificates',
        'list_devices',
        'list_domains',
        'list_expiring_certificates',
        'list_workflows',
    }

    for index, name in enumerate(
        [
            'list_certificates',
            'list_expiring_certificates',
            'list_devices',
            'list_domains',
            'list_cas',
            'list_workflows',
        ]
    ):
        response = _mcp(
            client,
            token,
            {'jsonrpc': '2.0', 'id': index + 2, 'method': 'tools/call', 'params': {'name': name, 'arguments': {}}},
        ).json()['result']
        assert response['isError'] is False
        assert response['structuredContent']['items'] == []

    health = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 20,
            'method': 'tools/call',
            'params': {'name': 'get_system_health', 'arguments': {}},
        },
    ).json()['result']['structuredContent']
    assert health['status'] == 'ok'
    assert 'database' in health
    assert 'hostname' not in health
    assert 'path' not in health

    capabilities = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 21,
            'method': 'tools/call',
            'params': {'name': 'get_server_capabilities', 'arguments': {}},
        },
    ).json()['result']['structuredContent']
    assert capabilities['protocol_version'] == '2025-06-18'
    assert capabilities['transports'] == ['streamable-http']


def test_recent_logs_tool_is_bounded_and_redacted(
    client: Any,
    enabled_config: McpServerConfig,
    settings: Any,
    tmp_path: Any,
) -> None:
    log_path = tmp_path / 'trustpoint.log'
    log_path.write_text(
        '2026-12-03 10:00:00,000 - trustpoint.alpha - INFO - service started\n'
        '2026-12-03 10:00:01,000 - trustpoint.beta - WARNING - client_secret=supersecret connected\n'
        'not a log line\n'
        '2026-12-03 10:00:02 - trustpoint.gamma - ERROR - '
        'Authorization: Bearer abc.def.ghi failed {"token": "jsonsecret"}\n',
        encoding='utf-8',
    )
    settings.LOG_FILE_PATH = log_path
    _user, client_id, secret = _service_account({'view_metrics', 'view_system_logs'})
    token = _token(client, client_id, secret)

    tools = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}).json()['result']['tools']
    assert 'get_recent_logs' in {tool['name'] for tool in tools}

    called = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'get_recent_logs', 'arguments': {'limit': 2}},
        },
    ).json()['result']
    assert called['isError'] is False
    entries = called['structuredContent']['entries']
    assert [entry['level'] for entry in entries] == ['WARNING', 'ERROR']
    serialized = json.dumps(called)
    assert 'supersecret' not in serialized
    assert 'abc.def.ghi' not in serialized
    assert 'jsonsecret' not in serialized
    assert '<redacted>' in serialized

    errors = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {'name': 'get_recent_logs', 'arguments': {'level': 'error'}},
        },
    ).json()['result']
    assert [entry['level'] for entry in errors['structuredContent']['entries']] == ['ERROR']


def test_list_notifications_tool_filters_and_paginates(client: Any, enabled_config: McpServerConfig) -> None:
    title = f'MCP notification {secrets.token_hex(4)}'
    message = NotificationMessageModel.objects.create(
        short_description=title,
        long_description='Notification detail for the MCP test.',
    )
    unread = NotificationStatus.objects.create(status=NotificationStatus.StatusChoices.NEW)
    confirmed = NotificationStatus.objects.create(status=NotificationStatus.StatusChoices.CONFIRMED)
    warning = NotificationModel.objects.create(
        notification_type=NotificationModel.NotificationTypes.WARNING,
        notification_source=NotificationModel.NotificationSource.CERTIFICATE,
        message_type=NotificationModel.NotificationMessageType.CUSTOM,
        message=message,
    )
    warning.statuses.set([unread])
    info = NotificationModel.objects.create(
        notification_type=NotificationModel.NotificationTypes.INFO,
        notification_source=NotificationModel.NotificationSource.SYSTEM,
        message_type=NotificationModel.NotificationMessageType.CUSTOM,
        message=message,
    )
    info.statuses.set([confirmed])

    _user, client_id, secret = _service_account({'manage_notifications'})
    token = _token(client, client_id, secret)
    tools = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}).json()['result']['tools']
    assert 'list_notifications' in {tool['name'] for tool in tools}

    def call(arguments: dict[str, Any], request_id: int) -> dict[str, Any]:
        return _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': request_id,
                'method': 'tools/call',
                'params': {'name': 'list_notifications', 'arguments': arguments},
            },
        ).json()['result']['structuredContent']

    page = call({'limit': 100}, 2)
    assert page['total'] >= 2
    assert title in {item['title'] for item in page['items']}
    assert page['items'][0]['type']

    unread_page = call({'unread_only': True}, 3)
    ids = {item['id'] for item in unread_page['items']}
    assert warning.pk in ids
    assert info.pk not in ids
    assert all('NEW' in item['statuses'] for item in unread_page['items'])

    warnings = call({'type': 'warning'}, 4)
    assert warning.pk in {item['id'] for item in warnings['items']}
    assert all(item['type'] == 'WARNING' for item in warnings['items'])

    searched = call({'search': title}, 5)
    assert searched['total'] >= 1
    assert title in {item['title'] for item in searched['items']}


def test_device_domain_and_ca_tools_return_allowlisted_metadata(
    client: Any, enabled_config: McpServerConfig, device_instance: dict[str, Any]
) -> None:
    device = device_instance['device']
    domain = device_instance['domain']
    _user, client_id, secret = _service_account({'manage_devices', 'manage_domains', 'manage_cas'})
    token = _token(client, client_id, secret)

    devices = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'list_devices', 'arguments': {}},
        },
    ).json()['result']['structuredContent']['items']
    assert devices[0]['common_name'] == device.common_name
    assert devices[0]['domain'] == domain.unique_name
    assert 'secret' not in devices[0]
    assert 'est_password' not in devices[0]

    domains = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'list_domains', 'arguments': {}},
        },
    ).json()['result']['structuredContent']['items']
    assert domains[0]['unique_name'] == domain.unique_name
    assert domains[0]['issuing_ca'] is not None

    cas_response = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {'name': 'list_cas', 'arguments': {}},
        },
    ).json()
    assert 'result' in cas_response, cas_response
    cas = cas_response['result']['structuredContent']['items']
    assert cas[0]['certificate']['subject_common_name']
    assert 'remote_host' not in cas[0]
    assert 'credential' not in cas[0]

    certs = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 4,
            'method': 'tools/call',
            'params': {'name': 'list_device_certificates', 'arguments': {'identifier': device.rfc_4122_uuid_str}},
        },
    ).json()['result']['structuredContent']
    assert certs['device']['id'] == device.rfc_4122_uuid_str
    assert certs['items'] == []


def test_certificate_tools_return_issued_certificate(
    client: Any, enabled_config: McpServerConfig, tls_client_credential_instance: dict[str, Any]
) -> None:
    issued = tls_client_credential_instance['issued_credential']
    device = tls_client_credential_instance['device']
    domain = tls_client_credential_instance['domain']
    certificate = issued.credential.certificates.first()
    assert certificate is not None

    _user, client_id, secret = _service_account({'issue_certificates', 'manage_devices'})
    token = _token(client, client_id, secret)

    def call(name: str, arguments: dict[str, Any], request_id: int) -> dict[str, Any]:
        return _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': request_id,
                'method': 'tools/call',
                'params': {'name': name, 'arguments': arguments},
            },
        ).json()['result']

    listing = call('list_certificates', {'limit': 10}, 1)['structuredContent']
    item = next(row for row in listing['items'] if row['fingerprint_sha256'] == certificate.sha256_fingerprint)
    assert item['subject_common_name'] == certificate.common_name
    assert item['device'] == device.common_name
    assert item['domain'] == domain.unique_name

    single = call('get_certificate', {'fingerprint': certificate.sha256_fingerprint}, 2)['structuredContent']
    assert single['fingerprint_sha256'] == certificate.sha256_fingerprint

    expiring = call('list_expiring_certificates', {'within_days': 30, 'limit': 10}, 3)['structuredContent']
    assert certificate.sha256_fingerprint in {row['fingerprint_sha256'] for row in expiring['items']}

    devices = call('list_devices', {'limit': 10}, 4)['structuredContent']['items']
    device_row = next(row for row in devices if row['id'] == device.rfc_4122_uuid_str)
    assert device_row['certificate_count'] == issued.credential.certificates.count()

    device_certificates = call('list_device_certificates', {'identifier': device.rfc_4122_uuid_str, 'limit': 10}, 5)[
        'structuredContent'
    ]
    returned = [
        row['fingerprint_sha256'] for credential in device_certificates['items'] for row in credential['certificates']
    ]
    assert certificate.sha256_fingerprint in returned


def test_list_device_certificates_truncates_per_credential(
    client: Any, enabled_config: McpServerConfig, tls_client_credential_instance: dict[str, Any]
) -> None:
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    from pki.models import CertificateModel  # noqa: PLC0415

    issued = tls_client_credential_instance['issued_credential']
    device = tls_client_credential_instance['device']
    key = ec.generate_private_key(ec.SECP256R1())
    now = timezone.now()
    issued.credential.certificates.clear()
    created = []
    for index in range(21):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f'bounded-{index}')])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        model = CertificateModel.save_certificate(certificate)
        CertificateModel.objects.filter(pk=model.pk).update(created_at=now - timedelta(seconds=index))
        issued.credential.certificates.add(model)
        created.append(model)

    _user, client_id, secret = _service_account({'manage_devices'})
    token = _token(client, client_id, secret)
    response = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {
                'name': 'list_device_certificates',
                'arguments': {'identifier': device.rfc_4122_uuid_str, 'limit': 10},
            },
        },
    )
    credential_row = response.json()['result']['structuredContent']['items'][0]
    assert len(credential_row['certificates']) == 20
    assert credential_row['certificates_truncated'] is True
    assert [row['fingerprint_sha256'] for row in credential_row['certificates']] == [
        model.sha256_fingerprint for model in created[:20]
    ]


def test_invalid_token_signature_and_inactive_account_are_rejected(
    client: Any, enabled_config: McpServerConfig
) -> None:
    user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    tampered = token[:-1] + ('a' if token[-1] != 'a' else 'b')
    assert _mcp(client, tampered, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}).status_code == 401

    user.is_active = False
    user.save(update_fields=['is_active'])
    assert _mcp(client, token, {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}).status_code == 401


def test_disabled_or_expired_service_credential_rejects_existing_token(
    client: Any, enabled_config: McpServerConfig
) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    credential = ServiceAccountCredential.objects.get(client_id=client_id)

    credential.is_active = False
    credential.save(update_fields=['is_active'])
    assert _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}).status_code == 401

    credential.is_active = True
    credential.expires_at = timezone.now() - timedelta(seconds=1)
    credential.save(update_fields=['is_active', 'expires_at'])
    assert _mcp(client, token, {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}).status_code == 401


def test_failed_auth_audit_is_bounded_per_source(client: Any, enabled_config: McpServerConfig, settings: Any) -> None:
    cache.clear()
    settings.TRUSTPOINT_MCP_AUTH_FAILURE_RATE_PER_MINUTE = 1
    before = AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_AUTHENTICATION_FAILED).count()

    for _ in range(3):
        response = client.post('/mcp', data='{}', content_type='application/json')
        assert response.status_code == 401

    after = AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_AUTHENTICATION_FAILED).count()
    assert after - before == 1


def test_log_redaction_masks_basic_authorization() -> None:
    from mcp_api.tools.system import _redact  # noqa: PLC0415

    redacted = _redact('Authorization: Basic c2E6c2VjcmV0')
    assert 'c2E6c2VjcmV0' not in redacted
    assert '<redacted>' in redacted


def test_log_redaction_masks_pins_passphrases_and_lowercase_keys() -> None:
    from mcp_api.tools.system import _redact  # noqa: PLC0415

    assert '123456' not in _redact('hsm_pin=123456')
    assert 'hunter2' not in _redact('passphrase: hunter2')
    assert _redact('private key material') == '[redacted private key material]'


def test_client_address_trusts_configured_proxy(settings: Any) -> None:
    from django.test import RequestFactory  # noqa: PLC0415

    from util.client_address import client_address  # noqa: PLC0415

    settings.TRUSTPOINT_TRUSTED_PROXY_IPS = ('10.0.0.5',)
    proxied = RequestFactory().get('/', REMOTE_ADDR='10.0.0.5', HTTP_X_REAL_IP='198.51.100.7')
    direct = RequestFactory().get('/', REMOTE_ADDR='203.0.113.9', HTTP_X_REAL_IP='198.51.100.7')
    assert client_address(proxied) == '198.51.100.7'
    assert client_address(direct) == '203.0.113.9'


def test_human_authorization_code_flow_issues_bound_tokens(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    params = _authorization_params(registered['client_id'], challenge)

    consent = client.get('/oauth/authorize', params)
    assert consent.status_code == 200
    assert b'Allow' in consent.content

    code = _approve(client, params)
    token_response = _exchange(client, code, registered['client_id'], verifier)
    assert token_response.status_code == 200, token_response.content
    body = token_response.json()
    decoded = AccessToken(body['access_token'])
    assert decoded['aud'] == RESOURCE
    assert decoded['iss'] == ISSUER
    assert decoded['tp_resource_type'] == 'mcp'
    assert int(decoded['user_id']) == user.pk

    assert _mcp(client, body['access_token'], {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}).status_code == 200
    assert AuditLog.objects.filter(
        operation_type=AuditLog.OperationType.MCP_OAUTH_AUTHORIZED,
        details__outcome='success',
        details__client_id=registered['client_id'],
    ).exists()

    replay = _exchange(client, code, registered['client_id'], verifier)
    assert replay.status_code == 400
    assert replay.json()['error'] == 'invalid_grant'

    refreshed = client.post(
        reverse('token_obtain_pair'),
        urlencode({'grant_type': 'refresh_token', 'refresh_token': body['refresh_token']}),
        content_type='application/x-www-form-urlencoded',
    )
    assert refreshed.status_code == 200, refreshed.content
    refreshed_access = refreshed.json()['access_token']
    assert _mcp(client, refreshed_access, {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}).status_code == 200

    user.set_password('changed-pw')
    user.save(update_fields=['password'])
    assert _mcp(client, refreshed_access, {'jsonrpc': '2.0', 'id': 3, 'method': 'ping'}).status_code == 401


def test_administrator_sso_policy_blocks_mcp_tokens_refresh_and_authorization(
    client: Any, enabled_config: McpServerConfig
) -> None:
    """Human MCP grants obey the administrator single sign-on requirement like REST tokens."""
    role = _role(BuiltinRole.ADMIN.value, {'access_mcp'})
    admin = TrustpointUser.objects.create_user(
        username='mcp-local-admin',
        password='pw',
        account_type=TrustpointUser.AccountType.HUMAN,
        role=role,
    )
    client.force_login(admin)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    params = _authorization_params(registered['client_id'], challenge)
    code = _approve(client, params)
    body = _exchange(client, code, registered['client_id'], verifier).json()
    assert _mcp(client, body['access_token'], {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}).status_code == 200

    OidcAuthenticationConfig.objects.create(
        pk=1,
        require_sso_for_admins=True,
        local_emergency_account='breakglass',
    )

    assert _mcp(client, body['access_token'], {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}).status_code == 401
    assert _refresh(client, body['refresh_token']).status_code == 400
    assert client.get('/oauth/authorize', params).status_code in {302, 403}


def test_forced_password_change_blocks_existing_mcp_token_and_refresh(
    client: Any, enabled_config: McpServerConfig
) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    code = _approve(client, _authorization_params(registered['client_id'], challenge))
    body = _exchange(client, code, registered['client_id'], verifier).json()

    user.must_change_password = True
    user.save(update_fields=['must_change_password'])

    response = _mcp(client, body['access_token'], {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    assert response.status_code == 401

    from mcp_api.oauth import OAuthError, refresh_access_token  # noqa: PLC0415

    with pytest.raises(OAuthError):
        refresh_access_token(refresh_token=body['refresh_token'])


def test_password_change_invalidates_mcp_refresh_token(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    code = _approve(client, _authorization_params(registered['client_id'], challenge))
    refresh_token = _exchange(client, code, registered['client_id'], verifier).json()['refresh_token']

    user.set_password('changed-pw')
    user.save(update_fields=['password'])

    response = _refresh(client, refresh_token)
    assert response.status_code == 400
    assert response.json()['error'] == 'invalid_grant'


def test_denied_consent_is_audited_as_a_failure(client: Any, enabled_config: McpServerConfig) -> None:
    client.force_login(_human({'issue_certificates'}))
    registered = _register_client(client)
    _verifier, challenge = _pkce()
    params = _authorization_params(registered['client_id'], challenge)

    response = client.post('/oauth/authorize', {**params, 'decision': 'deny'})
    assert response.status_code == 302
    assert AuditLog.objects.filter(
        operation_type=AuditLog.OperationType.MCP_AUTHENTICATION_FAILED,
        details__event='mcp.oauth.authorization',
        details__outcome='denied',
    ).exists()


def test_user_can_revoke_mcp_access_from_profile(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    code = _approve(client, _authorization_params(registered['client_id'], challenge))
    token = _exchange(client, code, registered['client_id'], verifier).json()
    assert _mcp(client, token['access_token'], {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}).status_code == 200

    pending_verifier, pending_challenge = _pkce()
    pending_code = _approve(client, _authorization_params(registered['client_id'], pending_challenge))

    profile_page = client.get(reverse('users:profile'))
    assert profile_page.status_code == 200
    assert b'MCP Access' in profile_page.content

    response = client.post(reverse('users:profile'), {'form_name': 'mcp_revoke'})
    assert response.status_code == 302
    assert _mcp(client, token['access_token'], {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'}).status_code == 401
    assert _exchange(client, pending_code, registered['client_id'], pending_verifier).status_code == 400

    refreshed = client.post(
        reverse('token_obtain_pair'),
        urlencode({'grant_type': 'refresh_token', 'refresh_token': token['refresh_token']}),
        content_type='application/x-www-form-urlencoded',
    )
    assert refreshed.status_code == 400
    assert refreshed.json()['error'] == 'invalid_grant'
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_OAUTH_REVOKED).exists()

    verifier, challenge = _pkce()
    new_code = _approve(client, _authorization_params(registered['client_id'], challenge))
    new_token = _exchange(client, new_code, registered['client_id'], verifier).json()
    assert _mcp(client, new_token['access_token'], {'jsonrpc': '2.0', 'id': 3, 'method': 'ping'}).status_code == 200


def test_token_endpoint_rejects_non_string_grant_type(client: Any) -> None:
    response = client.post(
        reverse('token_obtain_pair'),
        {'grant_type': ['client_credentials']},
        content_type='application/json',
    )
    assert response.status_code == 400
    assert response.json()['error'] == 'invalid_request'


def test_rest_refresh_token_cannot_be_used_for_mcp(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    rest_refresh = str(RefreshToken.for_user(user))
    response = client.post(
        reverse('token_obtain_pair'),
        urlencode({'grant_type': 'refresh_token', 'refresh_token': rest_refresh}),
        content_type='application/x-www-form-urlencoded',
    )
    assert response.status_code == 400
    assert response.json()['error'] == 'invalid_grant'


def test_mcp_refresh_token_cannot_mint_a_rest_token(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates', 'use_rest_api'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    code = _approve(client, _authorization_params(registered['client_id'], challenge))
    refresh_token = _exchange(client, code, registered['client_id'], verifier).json()['refresh_token']

    response = client.post(reverse('token_refresh'), {'refresh': refresh_token}, content_type='application/json')
    assert response.status_code == 401


def test_mcp_refresh_token_rotates_and_rejects_reuse(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    code = _approve(client, _authorization_params(registered['client_id'], challenge))
    first_refresh = _exchange(client, code, registered['client_id'], verifier).json()['refresh_token']

    rotated = _refresh(client, first_refresh)
    assert rotated.status_code == 200, rotated.content
    second_refresh = rotated.json()['refresh_token']
    assert second_refresh and second_refresh != first_refresh

    replay = _refresh(client, first_refresh)
    assert replay.status_code == 400
    assert replay.json()['error'] == 'invalid_grant'

    assert _refresh(client, second_refresh).status_code == 200


def test_refresh_mints_the_epoch_it_validated(  # noqa: ARG001 - fixture enables MCP
    client: Any, enabled_config: McpServerConfig
) -> None:
    user = _human({'issue_certificates'})
    refresh = RefreshToken.for_user(user)
    refresh['tp_mcp_epoch'] = 0
    McpUserRevocation.objects.create(user=user, epoch=1)

    # Simulate a revoke that lands after the refresh token's revocation check.
    with patch('mcp_api.oauth.is_token_revoked', return_value=False):
        response = client.post(
            reverse('token_obtain_pair'),
            urlencode({'grant_type': 'refresh_token', 'refresh_token': str(refresh)}),
            content_type='application/x-www-form-urlencoded',
        )

    assert response.status_code == 200, response.content
    access = AccessToken(response.json()['access_token'])
    assert access['tp_mcp_epoch'] == 0
    assert is_token_revoked(user, access) is True


def test_client_cleanup_keeps_recently_used_registrations(client: Any, enabled_config: McpServerConfig) -> None:
    old_used = McpOAuthClient.objects.create(client_id='mcp_old_used', redirect_uris=[REDIRECT_URI])
    old_unused = McpOAuthClient.objects.create(client_id='mcp_old_unused', redirect_uris=[REDIRECT_URI])
    old = timezone.now() - timedelta(days=40)
    McpOAuthClient.objects.filter(pk__in=[old_used.pk, old_unused.pk]).update(created_at=old)
    McpOAuthClient.objects.filter(pk=old_used.pk).update(last_used_at=timezone.now())

    _register_client(client)

    assert McpOAuthClient.objects.filter(pk=old_used.pk).exists()
    assert not McpOAuthClient.objects.filter(pk=old_unused.pk).exists()


def test_pkce_mismatch_does_not_consume_the_code(client: Any, enabled_config: McpServerConfig) -> None:
    user = _human({'issue_certificates'})
    client.force_login(user)
    registered = _register_client(client)
    verifier, challenge = _pkce()
    code = _approve(client, _authorization_params(registered['client_id'], challenge))

    _wrong_verifier, wrong_challenge = _pkce()
    assert _exchange(client, code, registered['client_id'], wrong_challenge).status_code == 400
    assert _exchange(client, code, registered['client_id'], verifier).status_code == 200


def test_oauth_requires_login_and_mcp_permission(client: Any, enabled_config: McpServerConfig) -> None:
    registered = _register_client(client)
    _verifier, challenge = _pkce()
    params = _authorization_params(registered['client_id'], challenge)

    anonymous = client.get('/oauth/authorize', params)
    assert anonymous.status_code == 302
    assert '/users/login/' in anonymous['Location']

    client.force_login(_human(set(), with_mcp=False))
    assert client.get('/oauth/authorize', params).status_code == 403


def test_registration_rejects_non_loopback_redirects(client: Any, enabled_config: McpServerConfig) -> None:
    for uri in ('https://attacker.example/callback', 'http://127.0.0.1:8000/cb?x=1', 'javascript:alert(1)'):
        response = client.post(
            '/.well-known/oauth-registration',
            data=json.dumps({'redirect_uris': [uri]}),
            content_type='application/json',
        )
        assert response.status_code == 400, uri
        assert response.json()['error'] == 'invalid_redirect_uri'


def test_registration_rejects_oversized_body(client: Any, enabled_config: McpServerConfig) -> None:
    response = client.post(
        '/.well-known/oauth-registration',
        data=b'x' * (MAX_REQUEST_BYTES + 1),
        content_type='application/json',
    )
    assert response.status_code == 413


def test_registration_rejects_deeply_nested_json(client: Any, enabled_config: McpServerConfig) -> None:
    response = client.post(
        '/.well-known/oauth-registration',
        data=b'[' * 2000 + b']' * 2000,
        content_type='application/json',
    )
    assert response.status_code == 400
    assert response.json()['error'] == 'invalid_client_metadata'


def test_authorization_rejects_unregistered_redirect_uri(client: Any, enabled_config: McpServerConfig) -> None:
    client.force_login(_human({'issue_certificates'}))
    registered = _register_client(client)
    _verifier, challenge = _pkce()
    params = _authorization_params(registered['client_id'], challenge)
    params['redirect_uri'] = 'http://127.0.0.1:9999/callback'
    response = client.get('/oauth/authorize', params)
    assert response.status_code == 400
    assert b'not registered' in response.content


def test_redirect_helper_rejects_non_loopback_target() -> None:
    """The redirect helper only allows loopback targets."""
    from mcp_api.oauth import OAuthError, _redirect_with  # noqa: PLC0415

    with pytest.raises(OAuthError):
        _redirect_with('https://evil.example/callback', {'state': 's'})


def test_rate_limit_uses_shared_cache(client: Any, enabled_config: McpServerConfig, settings: Any) -> None:
    settings.TRUSTPOINT_MCP_RATE_PER_MINUTE = 1
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    first = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    second = _mcp(client, token, {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'})
    assert first.status_code == 200
    assert second.status_code == 429


def test_cache_outage_fails_closed(client: Any, enabled_config: McpServerConfig) -> None:
    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    with patch('mcp_api.views.cache.add', side_effect=OSError('cache unavailable')):
        limited = _mcp(client, token, {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
    assert limited.status_code == 429

    before = AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_AUTHENTICATION_FAILED).count()
    with patch('mcp_api.views.cache.add', side_effect=OSError('cache unavailable')):
        denied = client.post('/mcp', data='{}', content_type='application/json')
    assert denied.status_code == 401
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_AUTHENTICATION_FAILED).count() == before


def test_successful_reads_are_sampled_per_minute(client: Any, enabled_config: McpServerConfig) -> None:
    user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    for request_id in range(3):
        response = _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': request_id,
                'method': 'tools/call',
                'params': {'name': 'list_certificates', 'arguments': {}},
            },
        )
        assert response.json()['result']['isError'] is False
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_TOOL_INVOKED, actor=user).count() == 1


def test_failed_tool_call_audits_are_capped_per_minute(client: Any, enabled_config: McpServerConfig) -> None:
    user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)
    for request_id in range(15):
        _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': request_id,
                'method': 'tools/call',
                'params': {'name': 'list_devices', 'arguments': {}},
            },
        )
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.MCP_TOOL_DENIED, actor=user).count() == 10


def test_documentation_tools_search_read_and_reject_traversal(client: Any, enabled_config: McpServerConfig) -> None:
    """Documentation tools search, read, and reject paths outside docs/source."""
    assert enabled_config.enabled
    _user, client_id, secret = _service_account({'view_help_pages'})
    token = _token(client, client_id, secret)

    def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = _mcp(
            client,
            token,
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}},
        )
        return cast('dict[str, Any]', response.json()['result'])

    search = call('search_documentation', {'query': 'MCP server', 'limit': 5})
    assert search['isError'] is False
    items = search['structuredContent']['items']
    assert items
    mcp_item = next(item for item in items if item['path'] == 'features/apis/mcp.md')
    assert all(item['url'].startswith('https://trustpoint.readthedocs.io/en/latest/') for item in items)
    assert all(item['url'].endswith('.html') for item in items)

    scoped = call('search_documentation', {'query': 'certificate', 'path_prefix': 'features/pki'})
    assert scoped['isError'] is False
    scoped_items = scoped['structuredContent']['items']
    assert scoped_items
    assert all(item['path'].startswith('features/pki/') for item in scoped_items)

    any_match = call('search_documentation', {'query': 'definitelynotaword mcp', 'match': 'any'})
    all_match = call('search_documentation', {'query': 'definitelynotaword mcp', 'match': 'all'})
    assert any_match['structuredContent']['items']
    assert all_match['structuredContent']['items'] == []

    read = call('read_documentation', {'path': 'getting_started/introduction.md'})
    assert read['isError'] is False
    assert 'Trustpoint' in read['structuredContent']['content']
    assert read['structuredContent']['path'] == 'getting_started/introduction.md'
    assert read['structuredContent']['url'].endswith('getting_started/introduction.html')

    section = call('read_documentation', {'path': 'features/apis/mcp.md', 'heading': mcp_item['heading']})
    assert section['isError'] is False
    assert section['structuredContent']['heading'] == mcp_item['heading']
    missing_heading = call('read_documentation', {'path': 'features/apis/mcp.md', 'heading': 'No Such Section'})
    assert missing_heading['isError'] is True
    fake_fence_heading = 'Username: device123, Password: secret'
    fenced_heading = call('read_documentation', {'path': 'features/apis/est.md', 'heading': fake_fence_heading})
    assert fenced_heading['isError'] is True
    fenced_search = call('search_documentation', {'query': 'Username device123'})
    assert all(item['heading'] != fake_fence_heading for item in fenced_search['structuredContent']['items'])
    from mcp_api.tools.docs import _parse_sections  # noqa: PLC0415

    nested = _parse_sections(
        'nested.md',
        '# Real title\n\n````markdown\n```text\n# Not a heading\n```\n````\n\n## Real section\nBody\n',
    )
    assert [section.heading for section in nested] == ['Real title', 'Real section']

    traversal = call('read_documentation', {'path': '../conf.py'})
    assert traversal['isError'] is True
    non_markdown = call('read_documentation', {'path': 'conf.py'})
    assert non_markdown['isError'] is True
    bad_prefix = call('search_documentation', {'query': 'mcp', 'path_prefix': '../features'})
    assert bad_prefix['isError'] is True


def test_log_redaction_masks_url_credentials_and_private_keys() -> None:
    from mcp_api.tools.system import _redact  # noqa: PLC0415

    url = _redact('DATABASE_URL=postgresql://trustpoint:s3cret@db/trustpoint_db')
    assert 's3cret' not in url
    assert '<redacted>' in url
    assert 'AAAA' not in _redact('private_key=AAAA')
    assert 'pass' not in _redact('see https://user:pass@example.test/path')


def test_recent_logs_keeps_multi_line_tracebacks(
    client: Any, enabled_config: McpServerConfig, settings: Any, tmp_path: Any
) -> None:
    log_path = tmp_path / 'trustpoint.log'
    log_path.write_text(
        '2026-12-03 10:00:02 - trustpoint.gamma - ERROR - request failed\n'
        'Traceback (most recent call last):\n'
        '  File "handler.py", line 1, in <module>\n'
        'ValueError: bad input\n',
        encoding='utf-8',
    )
    settings.LOG_FILE_PATH = log_path
    _user, client_id, secret = _service_account({'view_metrics', 'view_system_logs'})
    token = _token(client, client_id, secret)
    entries = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'get_recent_logs', 'arguments': {'level': 'error'}},
        },
    ).json()['result']['structuredContent']['entries']
    assert len(entries) == 1
    assert 'Traceback' in entries[0]['message']
    assert 'ValueError: bad input' in entries[0]['message']


def _certificate_with_window(
    common_name: str,
    not_before: Any,
    not_after: Any,
) -> CertificateModel:
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    model = CertificateModel.save_certificate(certificate)
    CertificateModel.objects.filter(pk=model.pk).update(not_valid_before=not_before, not_valid_after=not_after)
    model.refresh_from_db()
    return model


def test_certificate_status_filters_and_expiring_window(client: Any, enabled_config: McpServerConfig) -> None:
    now = timezone.now()
    valid = _certificate_with_window('filter-valid', now - timedelta(days=1), now + timedelta(days=1))
    expired = _certificate_with_window('filter-expired', now - timedelta(days=2), now - timedelta(days=1))
    revoked = _certificate_with_window('filter-revoked', now - timedelta(days=1), now + timedelta(days=1))
    RevokedCertificateModel.objects.create(certificate=revoked)
    not_yet = _certificate_with_window('filter-not-yet', now + timedelta(days=1), now + timedelta(days=2))

    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)

    def fingerprints(name: str, arguments: dict[str, Any]) -> set[str]:
        result = _mcp(
            client,
            token,
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}},
        ).json()['result']['structuredContent']
        return {row['fingerprint_sha256'] for row in result['items']}

    assert fingerprints('list_certificates', {'status': 'valid'}) == {valid.sha256_fingerprint}
    assert fingerprints('list_certificates', {'status': 'expired'}) == {expired.sha256_fingerprint}
    assert fingerprints('list_certificates', {'status': 'revoked'}) == {revoked.sha256_fingerprint}
    assert fingerprints('list_certificates', {'status': 'not_yet_valid'}) == {not_yet.sha256_fingerprint}
    assert fingerprints('list_expiring_certificates', {'within_days': 30}) == {valid.sha256_fingerprint}


def test_certificate_list_filters_by_domain_and_device(
    client: Any, enabled_config: McpServerConfig, tls_client_credential_instance: dict[str, Any]
) -> None:
    issued = tls_client_credential_instance['issued_credential']
    device = tls_client_credential_instance['device']
    domain = tls_client_credential_instance['domain']
    certificate = issued.credential.certificates.first()
    assert certificate is not None

    _user, client_id, secret = _service_account({'issue_certificates'})
    token = _token(client, client_id, secret)

    def fingerprints(arguments: dict[str, Any]) -> set[str]:
        result = _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': 1,
                'method': 'tools/call',
                'params': {'name': 'list_certificates', 'arguments': arguments},
            },
        ).json()['result']['structuredContent']
        return {row['fingerprint_sha256'] for row in result['items']}

    assert certificate.sha256_fingerprint in fingerprints({'domain': domain.unique_name, 'limit': 10})
    assert certificate.sha256_fingerprint in fingerprints({'device': device.common_name, 'limit': 10})
    assert certificate.sha256_fingerprint in fingerprints({'search': certificate.common_name, 'limit': 10})
    assert certificate.sha256_fingerprint in fingerprints({'search': certificate.serial_number, 'limit': 10})


def test_device_domain_ca_search_and_ordering(
    client: Any, enabled_config: McpServerConfig, device_instance: dict[str, Any]
) -> None:
    device = device_instance['device']
    domain = device_instance['domain']
    issuing_ca = device_instance['issuing_ca']
    _user, client_id, secret = _service_account({'manage_devices', 'manage_domains', 'manage_cas'})
    token = _token(client, client_id, secret)

    def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return _mcp(
            client,
            token,
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}},
        ).json()['result']['structuredContent']

    devices = call('list_devices', {'search': 'test-device', 'sort': '-common_name'})['items']
    assert devices[0]['common_name'] == device.common_name

    domains = call('list_domains', {'search': domain.unique_name})['items']
    assert domains[0]['unique_name'] == domain.unique_name

    cas = call('list_cas', {'search': issuing_ca.unique_name})['items']
    assert cas[0]['unique_name'] == issuing_ca.unique_name

    ca_detail = call('get_ca', {'unique_name': issuing_ca.unique_name})
    assert ca_detail['child_cas'] == []
    assert ca_detail['certificate_chain']
    assert ca_detail['certificate_chain'][0]['fingerprint_sha256'] == issuing_ca.ca_certificate_model.sha256_fingerprint


def test_workflow_status_returns_run_and_instance(client: Any, enabled_config: McpServerConfig) -> None:
    definition = Workflow2Definition.objects.create(
        name='mcp-status',
        yaml_text='',
        ir_json={},
        ir_hash='0' * 64,
    )
    run = Workflow2Run.objects.create(trigger_on='manual', event_json={})
    instance = Workflow2Instance.objects.create(
        definition=definition,
        run=run,
        event_json={},
        status='running',
        status_reason='waiting',
        current_step='approve',
        run_count=2,
    )
    _user, client_id, secret = _service_account({'manage_workflows'})
    token = _token(client, client_id, secret)

    def call(arguments: dict[str, Any]) -> dict[str, Any]:
        return _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': 1,
                'method': 'tools/call',
                'params': {'name': 'get_workflow_status', 'arguments': arguments},
            },
        ).json()['result']['structuredContent']

    run_status = call({'run_id': str(run.id)})
    assert run_status['kind'] == 'run'
    assert run_status['instance_counts'] == {'running': 1}

    instance_status = call({'instance_id': str(instance.id)})
    assert instance_status['kind'] == 'instance'
    assert instance_status['definition']['name'] == 'mcp-status'
    assert instance_status['current_step'] == 'approve'
    assert instance_status['run_count'] == 2

    summary_definition = Workflow2Definition.objects.create(
        name='mcp-summary',
        yaml_text='',
        trigger_on='device.created',
        ir_json={'workflow': {'steps': {'notify': {'type': 'email'}, 'decide': {'type': 'approval'}}}},
        ir_hash='1' * 64,
    )
    token = _token(client, client_id, secret)
    workflows = _mcp(
        client,
        token,
        {
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'list_workflows', 'arguments': {'trigger_on': 'device.created'}},
        },
    ).json()['result']['structuredContent']['items']
    summary = next(item for item in workflows if item['id'] == str(summary_definition.id))
    assert summary['step_count'] == TEST_WORKFLOW_STEP_COUNT
    assert summary['step_types'] == ['approval', 'email']


def test_pki_overview_counts_certificates_at_reported_timestamp() -> None:
    """Evaluate certificate expiry at the timestamp returned by the overview."""
    expires_at = timezone.now() - timedelta(days=1)
    before_expiry = expires_at - timedelta(microseconds=1)
    _certificate_with_window('mcp-expiry-boundary', expires_at - timedelta(days=1), expires_at)
    user = TrustpointUser()
    with patch('mcp_api.tools.system.timezone') as overview_clock:
        overview_clock.now.side_effect = [before_expiry, expires_at]
        before = get_pki_overview(user, {})
        at_expiry = get_pki_overview(user, {})

    assert before['timestamp'] == before_expiry.isoformat()
    assert before['counts']['certificates']['valid'] == 1
    assert at_expiry['timestamp'] == expires_at.isoformat()
    assert at_expiry['counts']['certificates']['expired'] == 1


def test_pki_overview_crl_truststore_and_chain_checks(
    client: Any,
    enabled_config: McpServerConfig,
    tls_client_credential_instance: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """PKI status tools report overview counts, CRL freshness, truststore health, and chain checks."""
    assert enabled_config.enabled
    ca = tls_client_credential_instance['issuing_ca']
    issued = tls_client_credential_instance['issued_credential']
    certificate = issued.credential.certificates.first()
    assert certificate is not None
    now = timezone.now()
    CrlModel.objects.create(
        ca=ca,
        crl_pem='',
        crl_number=TEST_CRL_NUMBER,
        this_update=now,
        next_update=now + timedelta(days=1),
        is_active=True,
    )
    truststore = TruststoreModel.objects.create(
        unique_name='mcp-truststore', intended_usage=TruststoreModel.IntendedUsage.TLS
    )
    TruststoreOrderModel.objects.create(trust_store=truststore, certificate=certificate, order=0)
    _user, client_id, secret = _service_account(
        {'view_metrics', 'manage_cas', 'manage_truststores', 'issue_certificates'}
    )
    token = _token(client, client_id, secret)

    def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        response = _mcp(
            client,
            token,
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}},
        )
        return cast('dict[str, Any]', response.json()['result'])

    overview = call('get_pki_overview', {})
    assert overview['isError'] is False
    overview_data = overview['structuredContent']
    assert overview_data['counts']['certificates']['total'] >= 1
    assert overview_data['counts']['cas']['total'] >= 1
    assert overview_data['crl_summary']['ok'] >= 1
    ca_names = []

    def collect(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            ca_names.append(node['unique_name'])
            collect(node['children'])

    collect(overview_data['ca_hierarchy'])
    assert ca.unique_name in ca_names

    crl_status = call('get_crl_status', {'unique_name': ca.unique_name})
    assert crl_status['isError'] is False
    crl_item = crl_status['structuredContent']['items'][0]
    assert crl_item['status'] == 'ok'
    assert crl_item['crl_number'] == TEST_CRL_NUMBER

    truststore_status = call('get_truststore_status', {'unique_name': truststore.unique_name})
    assert truststore_status['isError'] is False
    trust_item = truststore_status['structuredContent']['items'][0]
    assert trust_item['certificate_count'] == 1
    assert trust_item['status'] == 'attention'
    assert trust_item['expiring_within_30_days_count'] == 1
    assert trust_item['certificates'][0]['fingerprint_sha256'] == certificate.sha256_fingerprint

    ok_certificate = _certificate_with_window('mcp-ok-cert', now - timedelta(days=1), now + timedelta(days=60))
    ok_store = TruststoreModel.objects.create(
        unique_name='mcp-ok-truststore', intended_usage=TruststoreModel.IntendedUsage.GENERIC
    )
    TruststoreOrderModel.objects.create(trust_store=ok_store, certificate=ok_certificate, order=0)
    ok_status = call('get_truststore_status', {'unique_name': ok_store.unique_name})
    assert ok_status['structuredContent']['items'][0]['status'] == 'ok'

    child_ca = CaModel.objects.create(
        unique_name='mcp-keyless-child',
        parent_ca=ca,
        certificate=ca.ca_certificate_model,
        ca_type=CaModel.CaTypeChoice.KEYLESS,
    )
    missing_ca = CaModel.objects.create(
        unique_name='mcp-keyless-missing',
        certificate=ca.ca_certificate_model,
        ca_type=CaModel.CaTypeChoice.KEYLESS,
    )
    assert call('get_ca', {'unique_name': ca.unique_name})['structuredContent']['child_cas'] == [child_ca.unique_name]
    child_crl = call('get_crl_status', {'unique_name': child_ca.unique_name})
    assert child_crl['structuredContent']['items'][0]['status'] == 'not_applicable'
    missing_crl = call('get_crl_status', {'unique_name': missing_ca.unique_name})
    assert missing_crl['structuredContent']['items'][0]['status'] == 'not_applicable'

    attention_store = TruststoreModel.objects.create(
        unique_name='mcp-attention-truststore', intended_usage=TruststoreModel.IntendedUsage.GENERIC
    )
    expired_certificate = _certificate_with_window('mcp-expired-cert', now - timedelta(days=2), now - timedelta(days=1))
    expiring_certificate = _certificate_with_window(
        'mcp-expiring-cert', now - timedelta(days=1), now + timedelta(days=5)
    )
    TruststoreOrderModel.objects.create(trust_store=attention_store, certificate=expired_certificate, order=0)
    TruststoreOrderModel.objects.create(trust_store=attention_store, certificate=expiring_certificate, order=1)
    attention = call('get_truststore_status', {'unique_name': attention_store.unique_name})
    attention_item = attention['structuredContent']['items'][0]
    assert attention_item['status'] == 'attention'
    assert attention_item['expired_certificate_count'] == 1
    assert attention_item['expiring_within_30_days_count'] == 1

    expiring_store = TruststoreModel.objects.create(
        unique_name='mcp-expiring-truststore', intended_usage=TruststoreModel.IntendedUsage.GENERIC
    )
    TruststoreOrderModel.objects.create(trust_store=expiring_store, certificate=expiring_certificate, order=0)
    expiring_status = call('get_truststore_status', {'unique_name': expiring_store.unique_name})
    assert expiring_status['structuredContent']['items'][0]['status'] == 'attention'

    chain = call('check_certificate_chain', {'fingerprint': certificate.sha256_fingerprint})
    assert chain['isError'] is False
    chain_data = chain['structuredContent']
    assert chain_data['chain'][0]['fingerprint_sha256'] == certificate.sha256_fingerprint
    assert chain_data['chain_complete'] is True
    assert chain_data['signatures_valid'] is True
    assert chain_data['certificates_valid'] is True

    expired_chain = call('check_certificate_chain', {'fingerprint': expired_certificate.sha256_fingerprint})
    assert expired_chain['isError'] is False
    assert expired_chain['structuredContent']['certificates_valid'] is False
    assert expired_chain['structuredContent']['issues']
    cycle_name_certificate = _certificate_with_window(
        'bicycle-gateway', now - timedelta(days=2), now - timedelta(days=1)
    )
    cycle_name_chain = call('check_certificate_chain', {'fingerprint': cycle_name_certificate.sha256_fingerprint})
    assert cycle_name_chain['structuredContent']['chain_complete'] is True
    assert cycle_name_chain['structuredContent']['certificates_valid'] is False
    unknown_chain = call('check_certificate_chain', {'fingerprint': '0' * 64})
    assert unknown_chain['isError'] is True

    CertificateModel.objects.filter(pk=certificate.pk).update(issuer_id=None)
    missing_issuer = call('check_certificate_chain', {'fingerprint': certificate.sha256_fingerprint})
    assert missing_issuer['structuredContent']['chain_complete'] is False
    assert missing_issuer['structuredContent']['chain'][0]['issuer_fingerprint_sha256'] is None

    ca_certificate = ca.ca_certificate_model
    assert ca_certificate is not None
    CertificateModel.objects.filter(pk=ca_certificate.pk).update(issuer_id=certificate)
    CertificateModel.objects.filter(pk=certificate.pk).update(issuer_id=ca_certificate)
    cyclic_ca = call('get_ca', {'unique_name': ca.unique_name})
    assert cyclic_ca['isError'] is True
    assert 'Certificate issuer chain contains a cycle.' in caplog.text


def test_crl_status_missing_expired_and_ok_for_issuing_ca(
    client: Any, enabled_config: McpServerConfig, issuing_ca_instance: dict[str, Any]
) -> None:
    """Issuing CA CRL status moves through missing, expired, and ok."""
    assert enabled_config.enabled
    ca = issuing_ca_instance['issuing_ca']
    _user, client_id, secret = _service_account({'manage_cas'})
    token = _token(client, client_id, secret)

    def status() -> str:
        response = _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': 1,
                'method': 'tools/call',
                'params': {'name': 'get_crl_status', 'arguments': {'unique_name': ca.unique_name}},
            },
        )
        return cast('str', response.json()['result']['structuredContent']['items'][0]['status'])

    now = timezone.now()
    assert status() == 'missing'
    CrlModel.objects.create(
        ca=ca,
        crl_pem='',
        crl_number=1,
        this_update=now - timedelta(days=2),
        next_update=now - timedelta(days=1),
        is_active=True,
    )
    assert status() == 'expired'
    CrlModel.objects.create(
        ca=ca,
        crl_pem='',
        crl_number=2,
        this_update=now,
        next_update=now + timedelta(days=1),
        is_active=True,
    )
    assert status() == 'ok'


def test_list_audit_events_filters_and_validates(client: Any, enabled_config: McpServerConfig) -> None:
    """Audit events are readable with bounded filters and reject invalid filter values."""
    assert enabled_config.enabled
    user, client_id, secret = _service_account({'view_audit_log'})
    AuditLog.objects.create(
        operation_type=AuditLog.OperationType.MCP_TOOL_INVOKED,
        target_display='Target A',
        target_type='test.target',
        target_object_id='1',
        actor=user,
        details={'event': 'mcp.tool.call'},
    )
    AuditLog.objects.create(
        operation_type=AuditLog.OperationType.MCP_SERVER_ENABLED,
        target_display='Target B',
        target_type='test.other',
        target_object_id='2',
        details={'enabled': True},
    )
    AuditLog.objects.create(
        operation_type=AuditLog.OperationType.EXTERNAL_EVENT,
        target_display='Large target',
        target_type='test.large',
        target_object_id='3',
        details={'payload': 'x' * (MAX_AUDIT_DETAILS_CHARS * 2)},
    )
    token = _token(client, client_id, secret)

    def call(arguments: dict[str, Any]) -> dict[str, Any]:
        response = _mcp(
            client,
            token,
            {
                'jsonrpc': '2.0',
                'id': 1,
                'method': 'tools/call',
                'params': {'name': 'list_audit_events', 'arguments': arguments},
            },
        )
        return cast('dict[str, Any]', response.json()['result'])

    filtered = call({'operation_type': 'MCP_TOOL_INVOKED', 'actor': user.username})
    assert filtered['isError'] is False
    assert filtered['structuredContent']['total'] == 1
    item = filtered['structuredContent']['items'][0]
    assert item['target_display'] == 'Target A'
    assert item['details']['event'] == 'mcp.tool.call'

    recent = call({'target_type': 'test.other', 'since': (timezone.now() - timedelta(minutes=1)).isoformat()})
    assert recent['structuredContent']['total'] == 1
    assert recent['structuredContent']['items'][0]['target_display'] == 'Target B'

    old = call({'until': (timezone.now() - timedelta(days=1)).isoformat()})
    assert old['structuredContent']['total'] == 0

    large = call({'target_type': 'test.large'})
    large_item = large['structuredContent']['items'][0]
    assert large_item['details']['truncated'] is True
    assert len(large_item['details']['preview']) == MAX_AUDIT_DETAILS_CHARS

    bad_operation = call({'operation_type': 'NOT_A_REAL_OPERATION'})
    assert bad_operation['isError'] is True
    bad_timestamp = call({'since': 'not-a-date'})
    assert bad_timestamp['isError'] is True
