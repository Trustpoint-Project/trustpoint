# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""OAuth 2.0 authorization-code flow for interactive MCP clients.

Only public clients with loopback redirect URIs (RFC 8252) and PKCE S256 are
supported. Access tokens stay bound to the MCP resource and to a human account
that currently holds ``users.access_mcp``.
"""

# ruff: noqa: EM101 - OAuth error descriptions are intentionally inline literals.

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import secrets
from datetime import timedelta
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.views import redirect_to_login
from django.core.cache import cache
from django.db import transaction
from django.db.models import Q
from django.http import HttpResponseRedirect
from django.shortcuts import render, resolve_url
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.utils import get_md5_hash_password

from mcp_api.audit import record_mcp_event_safely
from mcp_api.auth import human_mcp_user
from mcp_api.config import enabled_config, mcp_enabled, mcp_resource_url, oauth_issuer
from mcp_api.constants import MAX_REQUEST_BYTES
from mcp_api.models import McpAuthorizationCode, McpOAuthClient, McpRefreshTokenUse
from mcp_api.revocation import current_epoch, is_token_revoked
from util.client_address import client_address

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

    from users.models import TrustpointUser

CODE_TTL = timedelta(minutes=5)
CLIENT_TTL = timedelta(days=30)
MAX_REDIRECT_URIS = 5
MAX_REDIRECT_URI_LENGTH = 500
MAX_STATE_LENGTH = 512
MAX_FIELD_LENGTH = 500
REGISTRATIONS_PER_MINUTE = 30
LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})
PKCE_RE = re.compile(r'^[A-Za-z0-9\-._~]{43,128}$')

AUTHORIZATION_PARAMETERS = (
    'response_type',
    'client_id',
    'redirect_uri',
    'state',
    'code_challenge',
    'code_challenge_method',
    'resource',
)


class OAuthError(Exception):
    """An OAuth error that is safe to return to the client."""

    def __init__(self, code: str, description: str, status: int = 400) -> None:
        """Store the OAuth error code, description, and HTTP status."""
        super().__init__(description)
        self.code = code
        self.description = description
        self.status = status


def _digest(value: str) -> str:
    """Return the hex SHA-256 digest used to store codes instead of plaintext."""
    return hashlib.sha256(value.encode()).hexdigest()


def _pkce_challenge(verifier: str) -> str:
    """Derive the S256 code challenge from a PKCE verifier."""
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')


def _text(value: object, limit: int = MAX_FIELD_LENGTH) -> str:
    """Return a bounded string, rejecting non-string input."""
    return value.strip()[:limit] if isinstance(value, str) else ''


def redirect_uri_supported(uri: str) -> bool:
    """Allow only absolute loopback HTTP(S) URIs without userinfo or fragments."""
    if not uri or len(uri) > MAX_REDIRECT_URI_LENGTH:
        return False
    parts = urlsplit(uri)
    if parts.scheme not in {'http', 'https'} or parts.fragment or parts.query:
        return False
    if parts.username or parts.password:
        return False
    return (parts.hostname or '').lower() in LOOPBACK_HOSTS


def _issue_tokens(user: TrustpointUser, epoch: int | None = None) -> dict[str, Any]:
    """Issue a resource-bound access token and a refresh token for a human user."""
    issuer = oauth_issuer()
    resource = mcp_resource_url()
    if not issuer or not resource:
        raise OAuthError('server_error', _('MCP authentication is not configured.'), 500)
    if epoch is None:
        epoch = current_epoch(user)
    refresh = RefreshToken.for_user(user)
    refresh['tp_mcp_epoch'] = epoch
    access = refresh.access_token
    access['iss'] = issuer
    access['aud'] = resource
    access['tp_resource'] = resource
    access['tp_resource_type'] = 'mcp'
    access['tp_mcp_epoch'] = refresh['tp_mcp_epoch']
    return {
        'access_token': str(access),
        'token_type': 'Bearer',
        'expires_in': int(access.lifetime.total_seconds()),
        'refresh_token': str(refresh),
    }


def register_client(payload: object, source: str = '') -> dict[str, Any]:
    """Register a public client for the authorization-code grant (RFC 7591)."""
    if not isinstance(payload, dict):
        raise OAuthError('invalid_client_metadata', _('Registration body must be a JSON object.'))
    _registration_budget(source)
    redirect_uris = payload.get('redirect_uris')
    if not isinstance(redirect_uris, list) or not 0 < len(redirect_uris) <= MAX_REDIRECT_URIS:
        raise OAuthError('invalid_redirect_uri', _('Provide between 1 and 5 redirect URIs.'))
    cleaned: list[str] = []
    for uri in redirect_uris:
        if not isinstance(uri, str) or not redirect_uri_supported(uri.strip()):
            raise OAuthError('invalid_redirect_uri', _('Only loopback redirect URIs are supported.'))
        if uri.strip() in cleaned:
            raise OAuthError('invalid_redirect_uri', _('Redirect URIs must be unique.'))
        cleaned.append(uri.strip())
    if payload.get('token_endpoint_auth_method', 'none') != 'none':
        raise OAuthError('invalid_client_metadata', _('Only public clients are supported.'))
    grant_types = payload.get('grant_types', ['authorization_code', 'refresh_token'])
    if not isinstance(grant_types, list) or not set(grant_types) <= {'authorization_code', 'refresh_token'}:
        raise OAuthError('invalid_client_metadata', _('Unsupported grant type.'))
    response_types = payload.get('response_types', ['code'])
    if not isinstance(response_types, list) or set(response_types) != {'code'}:
        raise OAuthError('invalid_client_metadata', _('Only the code response type is supported.'))
    name = _text(payload.get('client_name', ''), 100)

    cutoff = timezone.now() - CLIENT_TTL
    McpOAuthClient.objects.filter(
        Q(last_used_at__lt=cutoff) | Q(last_used_at__isnull=True, created_at__lt=cutoff)
    ).delete()
    client = McpOAuthClient.objects.create(
        client_id=f'mcp_{secrets.token_urlsafe(24)}',
        client_name=name,
        redirect_uris=cleaned,
    )
    return {
        'client_id': client.client_id,
        'client_id_issued_at': int(client.created_at.timestamp()),
        'client_name': client.client_name,
        'redirect_uris': client.redirect_uris,
        'token_endpoint_auth_method': 'none',
        'grant_types': ['authorization_code', 'refresh_token'],
        'response_types': ['code'],
    }


def _registration_budget(source: str) -> None:
    """Apply a small per-address budget so anonymous registration cannot flood the table."""
    minute = int(timezone.now().timestamp()) // 60
    key = f'mcp-client-registration:{source or "unknown"}:{minute}'
    try:
        # shortcut: FileBasedCache increments are not atomic across workers; the
        # budget is approximate, which is enough to stop accidental floods.
        count = 1 if cache.add(key, 1, timeout=70) else int(cache.incr(key))
    except ValueError:
        count = int(cache.get(key, 0)) + 1
        cache.set(key, count, timeout=70)
    if count > REGISTRATIONS_PER_MINUTE:
        raise OAuthError('temporarily_unavailable', _('Too many registration requests.'), 429)


def create_authorization_code(
    *,
    client: McpOAuthClient,
    user: TrustpointUser,
    redirect_uri: str,
    code_challenge: str,
    resource: str,
) -> str:
    """Store a single-use code and return its plaintext value."""
    now = timezone.now()
    code = secrets.token_urlsafe(32)
    McpOAuthClient.objects.filter(pk=client.pk).update(last_used_at=now)
    McpAuthorizationCode.objects.create(
        code_hash=_digest(code),
        client=client,
        user=user,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        resource=resource,
        expires_at=now + CODE_TTL,
    )
    McpAuthorizationCode.objects.filter(expires_at__lt=now - CODE_TTL).delete()
    return code


def exchange_authorization_code(
    *,
    code: object,
    client_id: object,
    redirect_uri: object,
    code_verifier: object,
    resource: object = '',
) -> dict[str, Any]:
    """Validate a code and PKCE verifier, then issue resource-bound tokens."""
    if not mcp_enabled():
        raise OAuthError('temporarily_unavailable', _('The MCP server is disabled.'), 503)
    code = _text(code)
    client_id = _text(client_id, 64)
    redirect_uri = _text(redirect_uri)
    code_verifier = _text(code_verifier, 128)
    resource = _text(resource)
    if not code or not client_id or not redirect_uri:
        raise OAuthError('invalid_request', _('code, client_id, and redirect_uri are required.'))
    if not PKCE_RE.match(code_verifier):
        raise OAuthError('invalid_grant', _('A valid PKCE code_verifier is required.'))

    now = timezone.now()
    with transaction.atomic():
        row = (
            McpAuthorizationCode.objects.select_for_update()
            .select_related('client', 'user')
            .filter(code_hash=_digest(code))
            .first()
        )
        if row is None or row.used_at is not None or row.expires_at <= now:
            raise OAuthError('invalid_grant', _('The authorization code is invalid or expired.'))
        if row.client.client_id != client_id:
            raise OAuthError('invalid_grant', _('The authorization code was not issued to this client.'))
        if row.redirect_uri != redirect_uri:
            raise OAuthError('invalid_grant', _('The redirect_uri does not match the authorization request.'))
        if resource and resource.rstrip('/') != row.resource.rstrip('/'):
            raise OAuthError('invalid_target', _('The requested resource is not available to this client.'))
        if not constant_time_compare(_pkce_challenge(code_verifier), row.code_challenge):
            raise OAuthError('invalid_grant', _('The PKCE code_verifier does not match.'))
        if not human_mcp_user(row.user):
            raise OAuthError('invalid_grant', _('The account is not authorized for MCP.'))
        row.used_at = now
        row.save(update_fields=['used_at'])
        return _issue_tokens(row.user)


@transaction.atomic
def refresh_access_token(*, refresh_token: object) -> dict[str, Any]:  # noqa: C901 - explicit grant checks
    """Mint a new MCP-bound access token from a valid refresh token."""
    if not mcp_enabled():
        raise OAuthError('temporarily_unavailable', _('The MCP server is disabled.'), 503)
    raw = _text(refresh_token, 4096)
    if not raw:
        raise OAuthError('invalid_request', _('refresh_token is required.'))
    try:
        token = RefreshToken(raw)  # type: ignore[arg-type]  # simplejwt accepts the raw string at runtime
    except TokenError:
        raise OAuthError('invalid_grant', _('The refresh token is invalid or expired.')) from None
    if token.get('token_type') != 'refresh':
        raise OAuthError('invalid_grant', _('The refresh token is invalid.'))
    if token.get('tp_mcp_epoch') is None:
        raise OAuthError('invalid_grant', _('The refresh token is not an MCP refresh token.'))
    try:
        user_id = int(token.get(api_settings.USER_ID_CLAIM))
    except (TypeError, ValueError):
        raise OAuthError('invalid_grant', _('The refresh token is invalid.')) from None
    user = get_user_model().objects.filter(pk=user_id).first()
    if user is None or not human_mcp_user(user):
        raise OAuthError('invalid_grant', _('The account is not authorized for MCP.'))
    if api_settings.CHECK_REVOKE_TOKEN and token.get(api_settings.REVOKE_TOKEN_CLAIM) != get_md5_hash_password(
        user.password
    ):
        raise OAuthError('invalid_grant', _('The refresh token is invalid.'))
    if is_token_revoked(user, token):
        raise OAuthError('invalid_grant', _('MCP access was revoked. Authorize the client again to reconnect.'))
    jti = token.get(api_settings.JTI_CLAIM)
    if not isinstance(jti, str) or not jti:
        raise OAuthError('invalid_grant', _('The refresh token is invalid.'))
    _used, created = McpRefreshTokenUse.objects.get_or_create(
        jti=jti,
        defaults={'expires_at': dt.datetime.fromtimestamp(int(token['exp']), tz=dt.UTC)},
    )
    if not created:
        raise OAuthError('invalid_grant', _('The refresh token has already been used.'))
    McpRefreshTokenUse.objects.filter(expires_at__lt=timezone.now()).delete()
    # Mint with the epoch that was validated, so a concurrent revoke still wins.
    return _issue_tokens(user, epoch=int(token.get('tp_mcp_epoch', 0)))


def authorization_response(request: HttpRequest, *, source: dict[str, Any]) -> HttpResponseBase:
    """Validate an authorization request and render consent or redirect back."""
    enabled_config()
    user = request.user
    if not getattr(user, 'is_authenticated', False):
        return redirect_to_login(request.get_full_path(), resolve_url(settings.LOGIN_URL))
    user = cast('TrustpointUser', user)

    params = {name: _text(source.get(name)) for name in AUTHORIZATION_PARAMETERS if name != 'state'}
    params['state'] = source.get('state', '')
    try:
        client, redirect_uri = _validate_authorization_request(params, user)
    except OAuthError as exception:
        return render(
            request,
            'mcp_api/authorize.html',
            {'error': exception.description},
            status=exception.status,
        )

    if request.method == 'POST':
        if source.get('decision') != 'allow':
            record_mcp_event_safely(
                event='mcp.oauth.authorization',
                outcome='denied',
                actor=user,
                details={'client_id': client.client_id},
            )
            return _redirect_with(redirect_uri, {'error': 'access_denied', 'state': params['state']})
        code = create_authorization_code(
            client=client,
            user=user,
            redirect_uri=redirect_uri,
            code_challenge=params['code_challenge'],
            resource=(params['resource'] or mcp_resource_url()).rstrip('/'),
        )
        record_mcp_event_safely(
            event='mcp.oauth.authorization',
            outcome='success',
            actor=user,
            details={'client_id': client.client_id, 'client_name': client.client_name},
        )
        return _redirect_with(redirect_uri, {'code': code, 'state': params['state']})

    return render(
        request,
        'mcp_api/authorize.html',
        {
            'client_name': client.client_name or client.client_id,
            'host': urlsplit(redirect_uri).netloc,
            'params': params,
        },
    )


def _validate_authorization_request(params: dict[str, str], user: Any) -> tuple[McpOAuthClient, str]:
    """Return the registered client and redirect URI, or raise a safe OAuth error."""
    if len(params['state']) > MAX_STATE_LENGTH:
        raise OAuthError('invalid_request', _('The state parameter is too long.'))
    if params['response_type'] != 'code':
        raise OAuthError('unsupported_response_type', _('Only response_type=code is supported.'))
    if not params['client_id']:
        raise OAuthError('invalid_request', _('client_id is required.'))
    client = McpOAuthClient.objects.filter(client_id=params['client_id']).first()
    if client is None:
        raise OAuthError('invalid_client', _('Unknown client.'), 401)
    # Return the registered copy, never the request value, so the redirect target
    # cannot carry anything the client did not register.
    redirect_uri = next((uri for uri in client.redirect_uris if uri == params['redirect_uri']), None)
    if redirect_uri is None:
        raise OAuthError('invalid_request', _('The redirect_uri is not registered for this client.'))
    if params['code_challenge_method'] != 'S256' or not PKCE_RE.match(params['code_challenge']):
        raise OAuthError('invalid_request', _('PKCE with the S256 method is required.'))
    resource = mcp_resource_url()
    if not resource:
        raise OAuthError('server_error', _('MCP authentication is not configured.'), 500)
    if params['resource'] and params['resource'].rstrip('/') != resource:
        raise OAuthError('invalid_target', _('The requested resource is not available to this client.'))
    if not human_mcp_user(user):
        raise OAuthError('access_denied', _('Your account is not authorized for MCP.'), 403)
    return client, redirect_uri


def _redirect_with(redirect_uri: str, values: dict[str, str]) -> HttpResponseRedirect:
    """Append response values to a validated redirect URI."""
    parts = urlsplit(redirect_uri)
    query = urlencode({key: value for key, value in values.items() if value})
    separator = '&' if parts.query else '?'
    target = redirect_uri + separator + query if query else redirect_uri
    if not redirect_uri_supported(redirect_uri):
        raise OAuthError('invalid_request', _('The redirect_uri is not registered for this client.'))
    if not url_has_allowed_host_and_scheme(
        target,
        allowed_hosts={parts.netloc},
        require_https=parts.scheme == 'https',
    ):
        raise OAuthError('invalid_request', _('The redirect_uri is not registered for this client.'))
    response = HttpResponseRedirect(target)
    response['Cache-Control'] = 'no-store'
    return response


@method_decorator(csrf_exempt, name='dispatch')
class ClientRegistrationView(View):
    """RFC 7591 dynamic client registration for public loopback clients."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest) -> HttpResponseBase:
        """Register a client or return an OAuth-shaped error."""
        from mcp_api.views import _json  # noqa: PLC0415 - avoids import cycles at module load

        enabled_config()
        content_length = request.META.get('CONTENT_LENGTH')
        try:
            if content_length and int(content_length) > MAX_REQUEST_BYTES:
                return _json(
                    {'error': 'invalid_client_metadata', 'error_description': 'Request body is too large.'},
                    status=413,
                )
            body = request.body
        except (ValueError, OSError):
            return _json(
                {'error': 'invalid_client_metadata', 'error_description': 'Request body is too large.'},
                status=413,
            )
        if len(body) > MAX_REQUEST_BYTES:
            return _json(
                {'error': 'invalid_client_metadata', 'error_description': 'Request body is too large.'},
                status=413,
            )
        try:
            payload = json.loads(body or b'{}')
            registration = register_client(payload, client_address(request))
        except OAuthError as exception:
            return _json(
                {'error': exception.code, 'error_description': exception.description},
                status=exception.status,
            )
        except (UnicodeDecodeError, ValueError, RecursionError):
            return _json({'error': 'invalid_client_metadata', 'error_description': 'Invalid JSON.'}, status=400)
        return _json(registration, status=201)


class AuthorizationView(View):
    """Browser consent endpoint for the authorization-code flow."""

    http_method_names = ('get', 'post')

    def get(self, request: HttpRequest) -> HttpResponseBase:
        """Render the consent page after validating the request."""
        return authorization_response(request, source=request.GET)

    def post(self, request: HttpRequest) -> HttpResponseBase:
        """Record the user's decision and redirect back to the client."""
        return authorization_response(request, source=request.POST)
