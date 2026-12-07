# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""OpenID Connect authorization-code login against one external identity provider."""

from __future__ import annotations

import base64
import hashlib
import os
import ssl
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import jwt as pyjwt
import requests
from django.core.cache import cache
from django.utils.crypto import constant_time_compare
from django.utils.translation import gettext as _

if TYPE_CHECKING:
    from management.models import OidcAuthenticationConfig

REQUEST_TIMEOUT_SECONDS = 5
DISCOVERY_CACHE_SECONDS = 3600
JWKS_CACHE_SECONDS = 300
LEEWAY_SECONDS = 60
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
_jwk_clients: dict[str, pyjwt.PyJWKClient] = {}


class OidcError(Exception):
    """An OIDC failure that is safe to show in a login error message."""


def _discovery_cache_key(issuer: str) -> str:
    """Hash the issuer so the cache key stays inside backend limits."""
    return 'trustpoint.oidc.https_discovery.' + hashlib.sha256(issuer.encode()).hexdigest()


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
    try:
        response = requests.get(
            issuer.rstrip('/') + '/.well-known/openid-configuration',
            allow_redirects=False,
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={'Accept': 'application/json'},
        )
        if response.status_code != requests.codes.ok:
            raise OidcError(_('The identity provider configuration could not be loaded.'))
        metadata = response.json()
    except (requests.RequestException, ValueError) as exc:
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
        )
        if response.status_code != requests.codes.ok:
            raise OidcError(_('The identity provider rejected the sign-in request.'))
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise OidcError(_('The identity provider rejected the sign-in request.')) from exc
    id_token = payload.get('id_token') if isinstance(payload, dict) else None
    if not isinstance(id_token, str) or not id_token:
        raise OidcError(_('The identity provider did not return an identity token.'))
    return id_token


def _ssl_context() -> ssl.SSLContext:
    """Trust the same CA bundle as requests, so private-CA providers also work for JWKS."""
    cafile = os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('CURL_CA_BUNDLE')
    return ssl.create_default_context(cafile=cafile or None)


def _jwk_client(jwks_uri: str) -> pyjwt.PyJWKClient:
    """Reuse one JWKS client per URI; PyJWT refetches it when a key id is unknown."""
    client = _jwk_clients.get(jwks_uri)
    if client is None:
        client = pyjwt.PyJWKClient(
            jwks_uri,
            lifespan=JWKS_CACHE_SECONDS,
            timeout=REQUEST_TIMEOUT_SECONDS,
            ssl_context=_ssl_context(),
        )
        _jwk_clients[jwks_uri] = client
    return client


def validate_id_token(
    config: OidcAuthenticationConfig,
    metadata: dict[str, Any],
    id_token: str,
    nonce: str,
) -> dict[str, Any]:
    """Verify the ID token signature and claims and return its claims."""
    try:
        signing_key = _jwk_client(metadata['jwks_uri']).get_signing_key_from_jwt(id_token)
        claims = pyjwt.decode(
            id_token,
            signing_key.key,
            algorithms=list(ALLOWED_ALGORITHMS),
            audience=config.client_id,
            issuer=config.issuer,
            leeway=LEEWAY_SECONDS,
            options={'require': ['exp', 'iat', 'aud', 'iss', 'sub']},
        )
    except pyjwt.PyJWTError as exc:
        raise OidcError(_('The identity token is invalid.')) from exc

    if not constant_time_compare(str(claims.get('nonce') or ''), nonce):
        raise OidcError(_('The identity token does not belong to this sign-in request.'))
    authorized_party = claims.get('azp')
    if authorized_party is not None and authorized_party != config.client_id:
        raise OidcError(_('The identity token was issued to a different client.'))
    audience = claims.get('aud')
    if isinstance(audience, list) and len(audience) > 1 and not authorized_party:
        raise OidcError(_('The identity token has multiple audiences without an authorized party.'))
    subject = claims.get('sub')
    if not isinstance(subject, str) or not subject:
        raise OidcError(_('The identity token has no subject.'))
    return claims
