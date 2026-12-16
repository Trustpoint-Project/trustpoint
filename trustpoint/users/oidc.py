# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""OpenID Connect authorization-code login against one external identity provider."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from functools import lru_cache
from typing import TYPE_CHECKING, Any, TypeIs
from urllib.parse import urlencode, urlsplit

import jwt as pyjwt
import requests
from django.conf import settings
from django.contrib.auth.models import Group
from django.core.cache import cache
from django.utils.crypto import constant_time_compare
from django.utils.translation import gettext as _

from management.models import OidcAuthenticationConfig
from users.models import BuiltinRole

if TYPE_CHECKING:
    from users.models import TrustpointUser

REQUEST_TIMEOUT_SECONDS = 5
MAX_OIDC_RESPONSE_BYTES = 1024 * 1024
DISCOVERY_CACHE_SECONDS = 3600
DISCOVERY_FAILURE_CACHE_SECONDS = 30
JWKS_CACHE_SECONDS = 300
LEEWAY_SECONDS = 60
LOGOUT_TOKEN_MAX_AGE_SECONDS = 300
BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
# Asymmetric algorithms only; an IdP must not be able to downgrade us to a shared secret.
ALLOWED_ALGORITHMS = (
    'RS256',
    'RS384',
    'RS512',
    'ES256',
    'ES384',
    'ES512',
    'PS256',
    'PS384',
    'PS512',
)


class OidcError(Exception):
    """An OIDC failure that is safe to show in a login error message."""


class OidcSigningKeysUnavailableError(OidcError):
    """A transient failure to fetch the provider's signing keys."""


def claim_digest(value: object) -> str:
    """Store and index opaque provider identifiers without retaining their raw values."""
    return hashlib.sha256(str(value).encode()).hexdigest() if value else ''


def _close_response(response: Any) -> None:
    """Close an OIDC HTTP response when it exposes a close method."""
    close = getattr(response, 'close', None)
    if callable(close):
        close()


def _bounded_json(response: Any) -> Any:
    """Read a bounded OIDC response body before parsing it as JSON."""
    if not hasattr(response, 'iter_content'):
        return response.json()
    raw = bytearray()
    try:
        for chunk in response.iter_content(8192):
            raw.extend(chunk)
            if len(raw) > MAX_OIDC_RESPONSE_BYTES:
                raise OidcError(_('The identity provider response is too large.'))
    finally:
        response.close()
    return json.loads(raw)


def _discovery_cache_key(issuer: str) -> str:
    """Hash the issuer so the cache key stays inside backend limits."""
    return 'trustpoint.oidc.client_secret_post_discovery.' + hashlib.sha256(issuer.encode()).hexdigest()


def _is_https_url(value: object) -> bool:
    """Require an HTTPS URL with a host."""
    if not isinstance(value, str):
        return False
    try:
        url = urlsplit(value)
    except ValueError:
        return False
    return url.scheme == 'https' and bool(url.hostname)


def discover(issuer: str) -> dict[str, Any]:
    """Load and cache the issuer's OpenID configuration."""
    if not _is_https_url(issuer):
        raise OidcError(_('The issuer must be an HTTPS URL.'))
    metadata = cache.get(_discovery_cache_key(issuer))
    if isinstance(metadata, dict):
        return metadata
    failure_key = _discovery_cache_key(issuer) + '.failed'
    if cache.get(failure_key):
        raise OidcError(_('The identity provider configuration could not be loaded.'))
    try:
        response = requests.get(
            issuer.rstrip('/') + '/.well-known/openid-configuration',
            allow_redirects=False,
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={'Accept': 'application/json'},
            stream=True,
        )
        if response.status_code != requests.codes.ok:
            _close_response(response)
            cache.set(failure_key, 'failed', DISCOVERY_FAILURE_CACHE_SECONDS)
            raise OidcError(_('The identity provider configuration could not be loaded.'))
        metadata = _bounded_json(response)
    except (requests.RequestException, ValueError, OSError) as exc:
        # A short negative cache keeps an IdP outage from tying up every web worker.
        cache.set(failure_key, 'failed', DISCOVERY_FAILURE_CACHE_SECONDS)
        raise OidcError(_('The identity provider configuration could not be loaded.')) from exc
    if not isinstance(metadata, dict) or metadata.get('issuer') != issuer:
        raise OidcError(_('The identity provider reported a different issuer than configured.'))
    if not all(
        _is_https_url(metadata.get(field))
        for field in (
            'authorization_endpoint',
            'token_endpoint',
            'jwks_uri',
        )
    ):
        raise OidcError(_('The identity provider must supply HTTPS authorization, token, and signing-key endpoints.'))
    auth_methods = metadata.get('token_endpoint_auth_methods_supported')
    if not isinstance(auth_methods, list) or 'client_secret_post' not in auth_methods:
        raise OidcError(_('The identity provider must support client_secret_post for the token endpoint.'))
    cache.set(_discovery_cache_key(issuer), metadata, DISCOVERY_CACHE_SECONDS)
    return metadata


def code_challenge(code_verifier: str) -> str:
    """Derive the PKCE S256 challenge from the verifier."""
    digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def authorization_url(  # noqa: PLR0913 - one call with explicit, named request values
    config: OidcAuthenticationConfig,
    metadata: dict[str, Any],
    *,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_verifier: str,
) -> str:
    """Build the authorization request redirect for the provider."""
    endpoint = str(metadata['authorization_endpoint'])
    query = urlencode(
        {
            'response_type': 'code',
            'client_id': config.client_id,
            'redirect_uri': redirect_uri,
            'scope': config.scopes or 'openid',
            'state': state,
            'nonce': nonce,
            'code_challenge': code_challenge(code_verifier),
            'code_challenge_method': 'S256',
        }
    )
    return endpoint + ('&' if '?' in endpoint else '?') + query


def fetch_id_token(
    config: OidcAuthenticationConfig,
    metadata: dict[str, Any],
    *,
    code: str,
    redirect_uri: str,
    code_verifier: str,
) -> str:
    """Exchange the authorization code for an ID token."""
    # shortcut: client_secret_post only; add client_secret_basic if a target provider requires it.
    try:
        response = requests.post(
            metadata['token_endpoint'],
            data={
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': redirect_uri,
                'client_id': config.client_id,
                'client_secret': config.client_secret,
                'code_verifier': code_verifier,
            },
            allow_redirects=False,
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={'Accept': 'application/json'},
            stream=True,
        )
        if response.status_code != requests.codes.ok:
            _close_response(response)
            raise OidcError(_('The identity provider rejected the sign-in request.'))
        payload = _bounded_json(response)
    except (requests.RequestException, ValueError, OSError) as exc:
        raise OidcError(_('The identity provider rejected the sign-in request.')) from exc
    id_token = payload.get('id_token') if isinstance(payload, dict) else None
    if not isinstance(id_token, str) or not id_token:
        raise OidcError(_('The identity provider did not return an identity token.'))
    return id_token


def is_role_mapping(mapping: object) -> TypeIs[dict[str, str]]:
    """Check that every mapping entry names a provider group and a Trustpoint role."""
    return isinstance(mapping, dict) and all(
        isinstance(group, str) and group and isinstance(role, str) and role for group, role in mapping.items()
    )


def is_administrator(user: TrustpointUser) -> bool:
    """Return whether the account carries administrator-level access."""
    return bool(user.is_superuser or user.is_staff or user.role.name == BuiltinRole.ADMIN)


def local_emergency_account(config: OidcAuthenticationConfig | None = None) -> str:
    """Return the account allowed to bypass the single sign-on requirement."""
    if config is None:
        config = (
            OidcAuthenticationConfig.objects.filter(pk=OidcAuthenticationConfig.SINGLETON_ID)
            .only('local_emergency_account')
            .first()
        )
    return (config.local_emergency_account if config else '') or str(
        getattr(settings, 'TRUSTPOINT_LOCAL_EMERGENCY_ACCOUNT', '')
    )


def is_local_emergency_account(user: TrustpointUser) -> bool:
    """Return whether this account is the designated local emergency login."""
    emergency = local_emergency_account()
    return bool(emergency and user.get_username() == emergency)


def sso_required_for_administrators(config: OidcAuthenticationConfig | None = None) -> bool:
    """Return whether deployments require administrators to use single sign-on."""
    # The bootstrap database has no OIDC schema; setup logins must stay local.
    if getattr(settings, 'TRUSTPOINT_IS_BOOTSTRAP', False):
        return False
    if config is None:
        config = (
            OidcAuthenticationConfig.objects.filter(pk=OidcAuthenticationConfig.SINGLETON_ID)
            .only('require_sso_for_admins')
            .first()
        )
    return bool(
        getattr(settings, 'TRUSTPOINT_SSO_REQUIRED_FOR_ADMINS', False)
        or (config is not None and config.require_sso_for_admins)
    )


def protects_local_emergency_account(user: TrustpointUser) -> bool:
    """Return whether removing the account would remove the enforced local fallback."""
    return sso_required_for_administrators() and is_local_emergency_account(user)


def local_login_allowed(user: TrustpointUser) -> bool:
    """Return whether local credentials may sign in this account."""
    if not sso_required_for_administrators() or not is_administrator(user):
        return True
    return is_local_emergency_account(user)


def session_configuration(config: OidcAuthenticationConfig) -> str:
    """Identify the client and group policy that authorized a browser session."""
    policy = json.dumps([config.issuer, config.client_id, config.groups_claim, config.role_mapping], sort_keys=True)
    return hashlib.sha256(policy.encode()).hexdigest()


def role_from_claims(config: OidcAuthenticationConfig, claims: dict[str, Any]) -> Group | None:
    """Return the Trustpoint role the provider grants, or ``None`` when no mapping is configured.

    A configured mapping is authoritative: missing, malformed, or ambiguous group
    claims grant nothing.
    """
    mapping = config.role_mapping
    if not is_role_mapping(mapping):
        raise OidcError(_('The identity provider role mapping is invalid.'))
    if not mapping:
        return None
    # shortcut: top-level signed ID token claim only; add a userinfo fetch or claim-path support if a target
    # provider keeps groups nested (for example Keycloak's realm_access.roles).
    groups = claims.get(config.groups_claim or 'groups')
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list) or not all(isinstance(group, str) and group for group in groups):
        raise OidcError(_('The identity provider group claim must contain group names.'))
    matches = {mapping[group] for group in groups if group in mapping}
    if len(matches) != 1:
        raise OidcError(_('Your identity provider groups do not grant exactly one Trustpoint role.'))
    role = Group.objects.exclude(name=BuiltinRole.SERVICE).filter(name=matches.pop()).first()
    if role is None:
        raise OidcError(_('The mapped Trustpoint role is unavailable for web sign-in.'))
    return role


class _BoundedJwkClient(pyjwt.PyJWKClient):
    """Fetch OIDC signing keys with the same response bounds as discovery."""

    def fetch_data(self) -> dict[str, Any]:
        """Cache a key set only after a bounded successful fetch."""
        try:
            with requests.get(
                self.uri,
                allow_redirects=False,
                timeout=self.timeout,
                stream=True,
                headers=self.headers,
            ) as response:
                if response.status_code != requests.codes.ok:
                    msg = 'The provider could not return its signing keys.'
                    raise pyjwt.PyJWKClientConnectionError(msg)
                payload = _bounded_json(response)
        except (OidcError, OSError, ValueError, requests.RequestException) as exc:
            msg = 'The provider signing keys could not be loaded.'
            raise pyjwt.PyJWKClientConnectionError(msg) from exc
        key_set = self._as_jwk_set_payload(payload)
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(key_set)
        self._last_successful_fetch = time.monotonic()
        return key_set


@lru_cache(maxsize=4)
def _jwk_client(jwks_uri: str) -> pyjwt.PyJWKClient:
    """Reuse one JWKS client per URI; PyJWT refetches it when a key id is unknown."""
    return _BoundedJwkClient(jwks_uri, lifespan=JWKS_CACHE_SECONDS, timeout=REQUEST_TIMEOUT_SECONDS)


def _decode_signed_token(
    config: OidcAuthenticationConfig,
    metadata: dict[str, Any],
    token: str,
    required_claims: list[str],
) -> dict[str, Any]:
    """Verify the signature, issuer, audience and time claims for either token type."""
    try:
        signing_key = _jwk_client(metadata['jwks_uri']).get_signing_key_from_jwt(token)
        claims = pyjwt.decode(
            token,
            signing_key.key,
            algorithms=list(ALLOWED_ALGORITHMS),
            audience=config.client_id,
            issuer=config.issuer,
            leeway=LEEWAY_SECONDS,
            options={'require': ['exp', 'iat', 'aud', 'iss', *required_claims]},
        )
    except pyjwt.PyJWKClientConnectionError as exc:
        raise OidcSigningKeysUnavailableError(_('The identity provider signing keys could not be loaded.')) from exc
    except (pyjwt.PyJWTError, OSError, ValueError) as exc:
        raise OidcError(_('The identity token is invalid.')) from exc
    audience = claims['aud']
    if isinstance(audience, list) and audience != [config.client_id]:
        raise OidcError(_('The identity token includes an unexpected audience.'))
    return claims


def validate_id_token(
    config: OidcAuthenticationConfig,
    metadata: dict[str, Any],
    id_token: str,
    nonce: str,
) -> dict[str, Any]:
    """Verify the ID token signature and claims and return its claims."""
    claims = _decode_signed_token(config, metadata, id_token, ['sub'])
    if not constant_time_compare(str(claims.get('nonce') or ''), nonce):
        raise OidcError(_('The identity token does not belong to this sign-in request.'))
    authorized_party = claims.get('azp')
    if authorized_party is not None and authorized_party != config.client_id:
        raise OidcError(_('The identity token was issued to a different client.'))
    subject = claims.get('sub')
    if not isinstance(subject, str) or not subject:
        raise OidcError(_('The identity token has no subject.'))
    if 'sid' in claims and (not isinstance(claims['sid'], str) or not claims['sid']):
        raise OidcError(_('The identity token contains an invalid session identifier.'))
    return claims


def validate_logout_token(
    config: OidcAuthenticationConfig, metadata: dict[str, Any], logout_token: str
) -> dict[str, Any]:
    """Verify a recent signed back-channel logout notification from the configured IdP."""
    claims = _decode_signed_token(config, metadata, logout_token, ['events', 'jti'])
    events = claims.get('events')
    subject = claims.get('sub')
    sid = claims.get('sid')
    if (
        not isinstance(events, dict)
        or not isinstance(events.get(BACKCHANNEL_LOGOUT_EVENT), dict)
        or 'nonce' in claims
        or not claims['jti']
        or any(key in claims and (not isinstance(claims[key], str) or not claims[key]) for key in ('sub', 'sid'))
        or not (subject or sid)
        or int(claims['iat']) < time.time() - LOGOUT_TOKEN_MAX_AGE_SECONDS
    ):
        raise OidcError(_('The logout token is invalid.'))
    return claims
