# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Authentication and role checks for the MCP endpoint."""

from __future__ import annotations

from typing import TYPE_CHECKING, NoReturn

from django.conf import settings
from django.utils.crypto import constant_time_compare
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.tokens import AccessToken
from rest_framework_simplejwt.utils import get_md5_hash_password

from mcp_api.config import mcp_resource_url, oauth_issuer, public_origin
from mcp_api.revocation import is_token_revoked
from users import oidc
from users.models import BuiltinRole, ServiceAccountCredential, TrustpointUser
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.http import HttpRequest


class McpAuthenticationError(Exception):
    """Signal a failed bearer authentication without exposing token details."""

    def __init__(self, code: str = 'invalid_token', description: str = 'The access token is invalid.') -> None:
        """Store the OAuth error code and a safe description."""
        super().__init__(description)
        self.code = code
        self.description = description


def _fail(code: str, description: str) -> NoReturn:
    """Raise a client-safe authentication error."""
    raise McpAuthenticationError(code, description)


def is_admin_user(user: object) -> bool:
    """Require the effective Admin role and a human account, not only staff flags."""
    if not getattr(user, 'is_authenticated', False) or not getattr(user, 'is_active', False):
        return False
    if getattr(user, 'account_type', None) != TrustpointUser.AccountType.HUMAN:
        return False
    # A mapped single sign-on role replaces the stored role for the session.
    role = getattr(user, 'oidc_role', None) or getattr(user, 'role', None)
    return bool(role is not None and getattr(role, 'name', None) == BuiltinRole.ADMIN)


def human_mcp_user(user: TrustpointUser | None) -> bool:
    """Require an active human account with current credentials and MCP access.

    A mapped single sign-on role is session-only, but the token exchange and
    every MCP request recheck the stored role, so consent must require it too.
    """
    if not (
        user is not None
        and user.is_active
        and user.account_type == TrustpointUser.AccountType.HUMAN
        and user.has_perm(AppPermissions.ACCESS_MCP)
        and oidc.local_login_allowed(user)
    ):
        return False
    # Password rotation only applies to accounts that have a local password to rotate.
    if user.has_usable_password() and (user.must_change_password or user.password_is_expired()):
        return False
    if user.oidc_role is None:
        return True
    stored = TrustpointUser.objects.select_related('role').filter(pk=user.pk).first()
    return bool(stored is not None and stored.has_perm(AppPermissions.ACCESS_MCP))


def origin_allowed(origin: str | None) -> bool:
    """Reject cross-origin browser requests while allowing non-browser clients."""
    if not origin:
        return True
    normalized = origin.rstrip('/')
    allowed = {public_origin().rstrip('/'), *(value.rstrip('/') for value in settings.CSRF_TRUSTED_ORIGINS)}
    return normalized in allowed


def _token_audience(token: AccessToken) -> str:
    """Normalize the JWT audience claim to the single supported resource."""
    audience = token.get('aud')
    if isinstance(audience, list):
        return str(audience[0]) if len(audience) == 1 else ''
    return str(audience or '')


def _user_id_from_token(token: AccessToken) -> int | None:
    """Return a bounded numeric user identifier from the JWT claim."""
    value = token.get(api_settings.USER_ID_CLAIM)
    try:
        user_id = int(value)
    except (TypeError, ValueError):
        return None
    return user_id if 0 < user_id <= 2**63 - 1 else None


def _credential_matches(token: AccessToken, user: TrustpointUser) -> bool:
    """Recheck the service-account credential bound at token issuance time."""
    client_id = token.get('svc_client_id')
    if not isinstance(client_id, str) or not client_id:
        return False
    credential = ServiceAccountCredential.for_token(user, client_id)
    return bool(
        credential is not None
        and credential.is_valid()
        and constant_time_compare(str(token.get('svc_credential_fingerprint', '')), credential.fingerprint())
    )


def authenticate_mcp_request(  # noqa: C901, PLR0912 - explicit fail-closed checks
    request: HttpRequest,
) -> TrustpointUser:
    """Validate a resource-bound bearer token and current account policy."""
    authorization = request.META.get('HTTP_AUTHORIZATION', '')
    if not authorization:
        _fail('invalid_request', 'A bearer access token is required.')
    scheme, _, raw_token = authorization.partition(' ')
    if scheme.lower() != 'bearer' or not raw_token or ' ' in raw_token:
        _fail('invalid_request', 'A bearer access token is required.')

    resource = mcp_resource_url()
    issuer = oauth_issuer()
    if not resource or not issuer:
        _fail('invalid_token', 'MCP authentication is not configured.')

    try:
        token = AccessToken(raw_token)
    except TokenError:
        _fail('invalid_token', 'The access token is invalid or expired.')

    if token.get('token_type') != 'access':
        _fail('invalid_token', 'A refresh token cannot be used for MCP.')
    if str(token.get('iss', '')) != issuer:
        _fail('invalid_token', 'The access token issuer is not accepted.')
    if _token_audience(token) != resource or str(token.get('tp_resource', '')) != resource:
        _fail('invalid_token', 'The access token is not intended for MCP.')
    if token.get('tp_resource_type') != 'mcp':
        _fail('invalid_token', 'The access token is not intended for MCP.')

    user_id = _user_id_from_token(token)
    user = TrustpointUser.objects.select_related('role').filter(pk=user_id).first() if user_id is not None else None
    if (
        user is None
        or not user.is_active
        or user.account_type
        not in {
            TrustpointUser.AccountType.HUMAN,
            TrustpointUser.AccountType.SERVICE,
        }
    ):
        _fail('invalid_token', 'The account is not active.')
    if user.account_type == TrustpointUser.AccountType.HUMAN and not oidc.local_login_allowed(user):
        _fail('invalid_token', 'The account must use single sign-on.')
    if (
        user.account_type == TrustpointUser.AccountType.HUMAN
        and user.has_usable_password()
        and (user.must_change_password or user.password_is_expired())
    ):
        _fail('invalid_token', 'The account must change its password before using MCP.')
    if not user.has_perm(AppPermissions.ACCESS_MCP):
        _fail('insufficient_scope', 'The account is not authorized for MCP.')
    if user.account_type == TrustpointUser.AccountType.SERVICE:
        if not _credential_matches(token, user):
            _fail('invalid_token', 'The service account credential is no longer active.')
    elif is_token_revoked(user, token):
        _fail('invalid_token', 'MCP access was revoked.')
    elif api_settings.CHECK_REVOKE_TOKEN and token.get(api_settings.REVOKE_TOKEN_CLAIM) != get_md5_hash_password(
        user.password
    ):
        _fail('invalid_token', 'The account credentials have changed.')
    return user


def authentication_challenge(error: str | None = None) -> str:
    """Return the RFC 9728 bearer challenge for the MCP resource."""
    challenge = f'Bearer realm="mcp", resource_metadata="{public_origin()}/.well-known/oauth-protected-resource/mcp"'
    return f'{challenge}, error="{error}"' if error else challenge
