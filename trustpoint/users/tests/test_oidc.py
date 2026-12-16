# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for OpenID Connect single sign-on."""

from __future__ import annotations

import time
from datetime import timedelta
from http import HTTPStatus
from json import JSONDecodeError
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt as pyjwt
import pytest
from asgiref.sync import async_to_sync
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import BACKEND_SESSION_KEY, SESSION_KEY
from django.contrib.auth.models import Group, Permission
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from management.models import AuditLog, OidcAuthenticationConfig
from users import oidc
from users.authentication import (
    OIDC_BACKEND,
    OIDC_BROWSER_SESSION_KEY,
    OIDC_CONFIGURATION_SESSION_KEY,
    OIDC_ROLE_SESSION_KEY,
    OidcBackend,
)
from users.form import (
    TrustpointPasswordChangeForm,
    TrustpointUserDetailsForm,
    TrustpointUserProfileForm,
    TrustpointUserRoleForm,
    TrustpointUserSsoLinkForm,
)
from users.management_backend import INTERACTIVE_BACKEND
from users.models import BuiltinRole, GroupProfile, OidcBrowserSession, TrustpointUser
from users.oidc_sessions import authorize_browser_session
from users.oidc_views import OIDC_FLOW_COOKIE_PREFIX, OIDC_SESSION_KEY
from users.permissions import AppPermissions
from util import encrypted_fields

ISSUER = 'https://idp.example.com/realms/trustpoint'
CLIENT_ID = 'trustpoint-web'
JWKS_URI = 'https://idp.example.com/realms/trustpoint/jwks'
NONCE = 'nonce-value'
STATE = 'state-value'
VERIFIER = 'verifier-value'
OK_STATUS = 200
REDIRECT_STATUS = 302
NOT_FOUND_STATUS = 404


def _config() -> OidcAuthenticationConfig:
    """Return an unsaved provider configuration for token checks."""
    return OidcAuthenticationConfig(
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret='client-secret',  # noqa: S106 - test fixture, not a credential
        scopes='openid email',
        enabled=True,
    )


def _metadata() -> dict[str, object]:
    """Return the subset of discovery metadata the flow uses."""
    return {
        'issuer': ISSUER,
        'authorization_endpoint': f'{ISSUER}/authorize',
        'token_endpoint': f'{ISSUER}/token',
        'token_endpoint_auth_methods_supported': ['client_secret_post'],
        'jwks_uri': JWKS_URI,
    }


def _claims(**overrides: object) -> dict[str, object]:
    """Build valid ID token claims, allowing individual claims to be overridden."""
    now = int(time.time())
    claims: dict[str, object] = {
        'iss': ISSUER,
        'aud': CLIENT_ID,
        'sub': 'subject-1',
        'nonce': NONCE,
        'iat': now,
        'exp': now + 300,
    }
    claims.update(overrides)
    return {key: value for key, value in claims.items() if value is not None}


@pytest.fixture
def signing_key() -> rsa.RSAPrivateKey:
    """Generate the provider's signing key."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def patch_jwks(monkeypatch: pytest.MonkeyPatch, signing_key: rsa.RSAPrivateKey) -> None:
    """Serve the public key without network access."""
    key = SimpleNamespace(key=signing_key.public_key())
    monkeypatch.setattr(
        oidc,
        '_jwk_client',
        lambda _uri: SimpleNamespace(get_signing_key_from_jwt=lambda _token: key),
    )


def _token(signing_key: rsa.RSAPrivateKey, claims: dict[str, object]) -> str:
    """Sign claims with the provider key."""
    return pyjwt.encode(claims, signing_key, algorithm='RS256', headers={'kid': 'key-1'})


def _pending_state(client: Client) -> str:
    """Return the state of the newest pending single sign-on request."""
    return next(
        key.removeprefix(OIDC_FLOW_COOKIE_PREFIX)
        for key in reversed(client.cookies)
        if key.startswith(OIDC_FLOW_COOKIE_PREFIX)
    )


def _force_oidc_login(
    client: Client, user: TrustpointUser, config: OidcAuthenticationConfig, role: Group | None = None
) -> None:
    """Set the authenticated session state normally written by the callback."""
    user.oidc_issuer = config.issuer
    user.oidc_subject = 'subject-1'
    user.save(update_fields=['oidc_issuer', 'oidc_subject'])
    _, browser_session = authorize_browser_session(config, _claims(), timezone.now())
    client.force_login(user, backend=OIDC_BACKEND)
    session = client.session
    session[OIDC_BROWSER_SESSION_KEY] = browser_session.pk
    session[OIDC_CONFIGURATION_SESSION_KEY] = oidc.session_configuration(config)
    session[OIDC_ROLE_SESSION_KEY] = role.pk if role is not None else None
    session.save()


def _finish_oidc_login(client: Client) -> None:
    """Complete the pending login through the browser callback."""
    response = client.get(reverse('users:oidc_callback'), {'state': _pending_state(client), 'code': 'code'})
    assert response.status_code == REDIRECT_STATUS


@pytest.fixture
def provider_claims(monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Allow browser tests to change the IdP response between authorizations."""
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', Mock(return_value='id-token'))
    validate = Mock(side_effect=lambda *_args: _claims())
    monkeypatch.setattr(oidc, 'validate_id_token', validate)
    return validate


def _logout_token(signing_key: rsa.RSAPrivateKey, **overrides: object) -> str:
    """Sign a provider logout notification with optional claim overrides."""
    claims: dict[str, object] = {
        'nonce': None,
        'events': {oidc.BACKCHANNEL_LOGOUT_EVENT: {}},
        'jti': 'event-1',
        **overrides,
    }
    return _token(signing_key, _claims(**claims))


def _post_logout_token(token: str) -> int:
    """Send the provider notification without a Trustpoint cookie or CSRF token."""
    client = Client(enforce_csrf_checks=True)
    return client.post(
        reverse('users:oidc_backchannel_logout'),
        urlencode({'logout_token': token}),
        content_type='application/x-www-form-urlencoded',
    ).status_code


@pytest.mark.django_db
def test_backend_resolves_only_the_bound_active_human_account() -> None:
    """Issuer and subject must both match, and the account must be usable."""
    user = TrustpointUser.objects.create_user('alice')
    user.oidc_issuer = ISSUER
    user.oidc_subject = 'subject-1'
    user.save()
    backend = OidcBackend()

    assert backend.authenticate(None, oidc_issuer=ISSUER, oidc_subject='subject-1') == user
    assert backend.authenticate(None, oidc_issuer='https://other.example', oidc_subject='subject-1') is None
    assert backend.authenticate(None, oidc_issuer=ISSUER, oidc_subject='subject-2') is None

    user.is_active = False
    user.save(update_fields=['is_active'])
    assert backend.authenticate(None, oidc_issuer=ISSUER, oidc_subject='subject-1') is None


@pytest.mark.django_db
def test_backend_ignores_password_and_service_account_credentials() -> None:
    """The OIDC backend must not consume other login attempts or service accounts."""
    service = TrustpointUser.objects.create_user('service', account_type=TrustpointUser.AccountType.SERVICE)
    service.oidc_issuer = ISSUER
    service.oidc_subject = 'subject-service'
    service.save()
    backend = OidcBackend()

    assert backend.authenticate(None, username='alice', password='secret') is None  # noqa: S106 - test fixture
    assert backend.authenticate(None, oidc_issuer=ISSUER, oidc_subject='subject-service') is None


@pytest.mark.usefixtures('patch_jwks')
@pytest.mark.parametrize('audience', [CLIENT_ID, [CLIENT_ID]])
def test_valid_id_token_is_accepted(signing_key: rsa.RSAPrivateKey, audience: str | list[str]) -> None:
    """A correctly signed token for this client and login request is accepted."""
    claims = oidc.validate_id_token(_config(), _metadata(), _token(signing_key, _claims(aud=audience)), NONCE)

    assert claims['sub'] == 'subject-1'


@pytest.mark.usefixtures('patch_jwks')
@pytest.mark.parametrize(
    'overrides',
    [
        {'iss': 'https://other.example'},
        {'aud': 'another-client'},
        {'exp': int(time.time()) - 300},
        {'nonce': 'another-nonce'},
        {'nonce': None},
        {'azp': 'another-client'},
        {'aud': [CLIENT_ID, 'another-client']},
        {'aud': [CLIENT_ID, 'another-client'], 'azp': CLIENT_ID},
    ],
    ids=[
        'wrong-issuer',
        'wrong-audience',
        'expired',
        'wrong-nonce',
        'missing-nonce',
        'wrong-azp',
        'multi-audience',
        'multi-audience-with-azp',
    ],
)
def test_invalid_claims_are_rejected(
    signing_key: rsa.RSAPrivateKey,
    overrides: dict[str, object],
) -> None:
    """Issuer, audience, lifetime, nonce, and authorized party must all be valid."""
    token = _token(signing_key, _claims(**overrides))

    with pytest.raises(oidc.OidcError):
        oidc.validate_id_token(_config(), _metadata(), token, NONCE)


@pytest.mark.usefixtures('patch_jwks')
def test_token_signed_by_another_key_is_rejected() -> None:
    """The JWKS key must verify the signature."""
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = _token(other_key, _claims())

    with pytest.raises(oidc.OidcError):
        oidc.validate_id_token(_config(), _metadata(), token, NONCE)


def test_removed_signing_key_is_rejected_after_cache_refresh(
    monkeypatch: pytest.MonkeyPatch,
    signing_key: rsa.RSAPrivateKey,
) -> None:
    """A previously used key must follow the lifetime of the key-set cache."""
    oidc._jwk_client.cache_clear()  # noqa: SLF001 - exercise the production key cache
    client = oidc._jwk_client(JWKS_URI)  # noqa: SLF001 - exercise the production key cache
    key = pyjwt.algorithms.RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    fetch = Mock(return_value={'keys': [{**key, 'kid': 'key-1'}]})
    monkeypatch.setattr(client, 'fetch_data', fetch)
    token = _token(signing_key, _claims())
    assert oidc.validate_id_token(_config(), _metadata(), token, NONCE)['sub'] == 'subject-1'

    fetch.return_value = {'keys': [{**key, 'kid': 'key-2'}]}
    assert client.jwk_set_cache is not None
    client.jwk_set_cache.put(None)

    with pytest.raises(oidc.OidcError):
        oidc.validate_id_token(_config(), _metadata(), token, NONCE)


def test_invalid_signing_key_response_is_reported_as_a_login_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A provider response that cannot be parsed becomes a handled sign-in failure."""
    client = Mock()
    client.get_signing_key_from_jwt.side_effect = JSONDecodeError('Expecting value', '<html>', 0)
    monkeypatch.setattr(oidc, '_jwk_client', Mock(return_value=client))

    with pytest.raises(oidc.OidcError, match='identity token is invalid'):
        oidc.validate_id_token(_config(), _metadata(), 'token', NONCE)


def test_non_200_discovery_and_token_responses_are_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failed provider responses must release their streaming connection."""
    discovery = Mock(status_code=HTTPStatus.SERVICE_UNAVAILABLE)
    exchange = Mock(status_code=HTTPStatus.BAD_REQUEST)
    monkeypatch.setattr(oidc.requests, 'get', Mock(return_value=discovery))
    monkeypatch.setattr(oidc.requests, 'post', Mock(return_value=exchange))

    with pytest.raises(oidc.OidcError):
        oidc.discover('https://non-200.example')
    with pytest.raises(oidc.OidcError):
        oidc.fetch_id_token(
            _config(),
            _metadata(),
            code='code',
            redirect_uri='https://testserver/callback/',
            code_verifier=VERIFIER,
        )

    discovery.close.assert_called_once()
    exchange.close.assert_called_once()


def test_oidc_login_start_is_throttled_and_cleans_expired_sessions(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Anonymous login starts are bounded and expired flow rows are removed inline."""
    from django.contrib.sessions.backends.db import SessionStore

    from users import oidc_views

    _config().save()
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc_views, 'OIDC_LOGIN_RATE_PER_MINUTE', 1)
    source = f'oidc-throttle-{time.time_ns()}'
    monkeypatch.setattr(oidc_views, 'client_address', lambda _request: source)
    expired = SessionStore()
    expired.set_expiry(-1)
    expired.create()

    first = client.get(reverse('users:oidc_login'))
    assert first.status_code == REDIRECT_STATUS
    assert not SessionStore().exists(expired.session_key)
    second = client.get(reverse('users:oidc_login'))
    assert second.status_code == 429


def test_discovery_rejects_a_different_issuer(monkeypatch: pytest.MonkeyPatch) -> None:
    """The discovered document must belong to the configured issuer."""
    payload = {**_metadata(), 'issuer': 'https://other.example'}
    monkeypatch.setattr(oidc.requests, 'get', lambda *_args, **_kwargs: _response(payload))

    with pytest.raises(oidc.OidcError):
        oidc.discover(ISSUER)


@pytest.mark.parametrize('endpoint', ['authorization_endpoint', 'token_endpoint', 'jwks_uri'])
def test_discovery_requires_https_endpoints(monkeypatch: pytest.MonkeyPatch, endpoint: str) -> None:
    """Every provider endpoint must be delivered over HTTPS."""
    payload = {**_metadata(), endpoint: 'http://idp.example.com/insecure'}
    monkeypatch.setattr(oidc.requests, 'get', Mock(return_value=_response(payload)))

    with pytest.raises(oidc.OidcError, match='HTTPS'):
        oidc.discover(ISSUER)


def test_discovery_and_token_exchange_reject_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even a redirect carrying a valid-looking JSON body must be rejected."""
    discovery = Mock(return_value=_response(_metadata(), HTTPStatus.TEMPORARY_REDIRECT))
    exchange = Mock(return_value=_response({'id_token': 'unused'}, HTTPStatus.TEMPORARY_REDIRECT))
    monkeypatch.setattr(oidc.requests, 'get', discovery)
    monkeypatch.setattr(oidc.requests, 'post', exchange)

    with pytest.raises(oidc.OidcError):
        oidc.discover(ISSUER)
    with pytest.raises(oidc.OidcError):
        oidc.fetch_id_token(
            _config(),
            _metadata(),
            code='code',
            redirect_uri='https://testserver/callback/',
            code_verifier=VERIFIER,
        )

    assert discovery.call_args.kwargs['allow_redirects'] is False
    assert exchange.call_args.kwargs['allow_redirects'] is False


def test_discovery_requires_all_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    """Incomplete provider metadata is rejected."""
    payload = {key: value for key, value in _metadata().items() if key != 'token_endpoint'}
    monkeypatch.setattr(oidc.requests, 'get', lambda *_args, **_kwargs: _response(payload))

    with pytest.raises(oidc.OidcError):
        oidc.discover(ISSUER)


@pytest.mark.parametrize('methods', [{}, {'token_endpoint_auth_methods_supported': ['client_secret_basic']}])
def test_discovery_requires_client_secret_post(monkeypatch: pytest.MonkeyPatch, methods: dict[str, object]) -> None:
    """Missing discovery metadata defaults to Basic auth, which Trustpoint cannot use."""
    metadata = _metadata()
    del metadata['token_endpoint_auth_methods_supported']
    monkeypatch.setattr(oidc.requests, 'get', Mock(return_value=_response({**metadata, **methods})))

    with pytest.raises(oidc.OidcError, match='client_secret_post'):
        oidc.discover(ISSUER)


def test_failed_discovery_is_briefly_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unreachable provider must not stall every login attempt for the full timeout."""
    get = Mock(side_effect=oidc.requests.ConnectionError)
    monkeypatch.setattr(oidc.requests, 'get', get)

    for _ in range(2):
        with pytest.raises(oidc.OidcError, match='could not be loaded'):
            oidc.discover(ISSUER)

    assert get.call_count == 1


def test_authorization_url_contains_pkce_state_and_nonce() -> None:
    """The redirect carries the values the callback later verifies."""
    url = oidc.authorization_url(
        _config(),
        _metadata(),
        redirect_uri='https://trustpoint.example/users/login/oidc/callback/',
        state=STATE,
        nonce=NONCE,
        code_verifier=VERIFIER,
    )
    query = parse_qs(urlsplit(url).query)

    assert query['code_challenge_method'] == ['S256']
    assert query['state'] == [STATE]
    assert query['nonce'] == [NONCE]
    assert query['scope'] == ['openid email']
    assert query['code_challenge'] == [oidc.code_challenge(VERIFIER)]


def _response(payload: dict[str, object], status_code: HTTPStatus = HTTPStatus.OK) -> SimpleNamespace:
    """Return a minimal requests response double."""
    return SimpleNamespace(status_code=status_code, json=lambda: payload)


@pytest.mark.django_db
def test_callback_rejects_a_mismatched_state(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """A response must belong to the session that started the flow."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    exchange = Mock()
    monkeypatch.setattr(oidc, 'fetch_id_token', exchange)
    client.get(reverse('users:login'))
    session = client.session
    session[OIDC_SESSION_KEY] = {
        STATE: {
            'issuer': ISSUER,
            'client_id': CLIENT_ID,
            'state': STATE,
            'nonce': NONCE,
            'verifier': VERIFIER,
            'redirect_uri': 'https://testserver/users/login/oidc/callback/',
            'next': '',
            'started_at': timezone.now().timestamp(),
        },
    }
    session.save()

    response = client.get(reverse('users:oidc_callback'), {'state': 'forged', 'code': 'code'})

    assert response.status_code == REDIRECT_STATUS
    assert '_auth_user_id' not in client.session
    exchange.assert_not_called()
    # A forged callback must not cancel the attempt that is still in flight.
    assert STATE in client.session[OIDC_SESSION_KEY]


@pytest.mark.django_db
def test_oidc_attempts_remain_independent_for_two_tabs(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """Each flow requires its own browser proof and remains consumable after another tab starts."""
    _config().save()
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    exchange = Mock(return_value='id-token')
    monkeypatch.setattr(oidc, 'fetch_id_token', exchange)
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(sub='unlinked'))
    client.get(reverse('users:oidc_login'))
    first = _pending_state(client)
    client.get(reverse('users:oidc_login'))
    second = _pending_state(client)
    assert first != second

    callback = reverse('users:oidc_callback')
    Client().get(callback, {'state': first, 'code': 'code'})
    exchange.assert_not_called()
    client.get(callback, {'state': first, 'code': 'code'})
    client.get(callback, {'state': second, 'code': 'code'})
    client.get(callback, {'state': first, 'code': 'code'})
    assert exchange.call_count == 2


@pytest.mark.django_db
def test_callback_rejects_an_unlinked_subject(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """A valid token for an unknown subject must not create or log in an account."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(sub='unknown'))
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response.status_code == REDIRECT_STATUS
    assert '_auth_user_id' not in client.session


@pytest.mark.django_db
def test_callback_logs_in_a_linked_subject(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """A valid token for a bound account starts an authenticated session."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    user = TrustpointUser.objects.create_user('alice')
    user.oidc_issuer = ISSUER
    user.oidc_subject = 'subject-1'
    user.save()
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims())
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response.status_code == REDIRECT_STATUS
    assert client.session['_auth_user_id'] == str(user.pk)

    response = client.get(response['Location'], HTTP_SSL_CLIENT_CERT='stale-client-certificate')

    assert response.wsgi_request.user == user
    assert client.session[BACKEND_SESSION_KEY] == OIDC_BACKEND


@pytest.mark.django_db
@pytest.mark.parametrize(
    'change',
    [{'issuer': 'https://new-idp.example.com'}, {'client_id': 'new-client'}, {'enabled': False}],
)
def test_callback_requires_the_original_provider_configuration(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, str | bool],
) -> None:
    """Require a fresh sign-in when the provider or its client changes."""
    _config().save()
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    exchange = Mock()
    monkeypatch.setattr(oidc, 'fetch_id_token', exchange)
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    OidcAuthenticationConfig.objects.filter(pk=1).update(**change)

    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response['Location'] == reverse('users:login')
    assert OIDC_SESSION_KEY not in client.session
    exchange.assert_not_called()


@pytest.mark.django_db
def test_login_start_is_unavailable_when_disabled(client: Client) -> None:
    """A disabled provider must not expose the redirect endpoint."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=False, issuer=ISSUER, client_id=CLIENT_ID)

    assert client.get(reverse('users:oidc_login')).status_code == NOT_FOUND_STATUS


@pytest.mark.django_db
def test_login_page_offers_single_sign_on_when_enabled(client: Client) -> None:
    """The login page links to the provider flow only when it is enabled."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)

    response = client.get(reverse('users:login'))

    assert response.status_code == OK_STATUS
    assert reverse('users:oidc_login').encode() in response.content


@pytest.mark.django_db
def test_password_login_survives_an_unreadable_oidc_secret(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """The password login path must work without decrypting the provider secret."""
    _config().save()
    user = TrustpointUser.objects.create_user('alice', password='local-password')  # noqa: S106 - test fixture
    decrypt = Mock(side_effect=RuntimeError('Secret backend unavailable'))
    monkeypatch.setattr(encrypted_fields, 'decrypt_app_secret', decrypt)
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())

    assert client.get(reverse('users:login')).status_code == OK_STATUS
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    decrypt.assert_not_called()
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})
    assert response['Location'] == reverse('users:login')
    decrypt.assert_called_once()

    response = client.post(reverse('users:login'), {'username': user.username, 'password': 'local-password'})
    assert response.status_code == REDIRECT_STATUS
    assert client.session[SESSION_KEY] == str(user.pk)
    decrypt.assert_called_once()


@pytest.mark.django_db
def test_configuration_page_renders_for_a_superuser(client: Client) -> None:
    """The settings page shows the callback URI that must be registered at the provider."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )

    response = client.get(reverse('management:oidc_authentication'))

    assert response.status_code == OK_STATUS
    assert reverse('users:oidc_callback').encode() in response.content
    assert 'name="clear_client_secret"' in response.text
    assert response.context['form'].fields['client_secret'].widget.input_type == 'password'

    overview = client.get(reverse('management:user_authentication'))
    assert overview.status_code == OK_STATUS
    assert reverse('management:oidc_authentication').encode() in overview.content


@pytest.mark.django_db
def test_configuration_page_saves_a_disabled_provider(client: Client) -> None:
    """Saving while disabled must persist the settings without contacting the provider."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )

    url = reverse('management:oidc_authentication')
    data = {'issuer': ISSUER, 'client_id': CLIENT_ID, 'client_secret': 'client-secret', 'scopes': 'openid email'}
    response = client.post(url, data)

    assert response.status_code == REDIRECT_STATUS
    config = OidcAuthenticationConfig.objects.get(pk=1)
    assert config.enabled is False
    assert config.client_secret == 'client-secret'  # noqa: S105 - test fixture

    response = client.post(url, {**data, 'enabled': 'on', 'scopes': 'email'})
    assert response.status_code == OK_STATUS
    assert 'client-secret' not in response.text

    response = client.post(url, {**data, 'client_secret': '', 'clear_client_secret': 'on'})
    assert response.status_code == REDIRECT_STATUS
    config.refresh_from_db()
    assert config.client_secret == ''


@pytest.mark.django_db
def test_environment_enforcement_validates_the_effective_emergency_account(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stored override must allow recovery even when the deployment sets the policy."""
    admin = TrustpointUser.objects.create_superuser('breakglass')
    staff_role = Group.objects.create(name='Staff without superuser access')
    GroupProfile.objects.create(group=staff_role, grants_staff=True)
    TrustpointUser.objects.create_user('staff', role=staff_role)
    client.force_login(admin)
    monkeypatch.setattr(oidc.settings, 'TRUSTPOINT_SSO_REQUIRED_FOR_ADMINS', True)
    monkeypatch.setattr(oidc.settings, 'TRUSTPOINT_LOCAL_EMERGENCY_ACCOUNT', admin.username)
    url = reverse('management:oidc_authentication')

    for username in ('missing', 'staff'):
        response = client.post(url, {'local_emergency_account': username, 'scopes': 'openid'})
        assert response.status_code == OK_STATUS
        assert 'active human superuser' in str(response.context['form'].errors['local_emergency_account'])
        assert OidcAuthenticationConfig.get().local_emergency_account == ''

    assert client.post(url, {'scopes': 'openid'}).status_code == REDIRECT_STATUS
    assert oidc.local_emergency_account() == admin.username


@pytest.mark.django_db
@pytest.mark.parametrize('change', [{'issuer': 'https://other.example'}, {'client_id': 'other-client'}])
def test_configuration_cannot_carry_a_secret_to_another_client(client: Client, change: dict[str, str]) -> None:
    """Changing the provider binding requires an explicit secret action even while disabled."""
    config = _config()
    config.save()
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )
    url = reverse('management:oidc_authentication')
    data = {'issuer': ISSUER, 'client_id': CLIENT_ID, 'scopes': 'openid email', **change}

    response = client.post(url, data)

    assert response.status_code == OK_STATUS
    assert 'client_secret' in response.context['form'].errors
    config.refresh_from_db()
    assert (config.issuer, config.client_id) == (ISSUER, CLIENT_ID)

    assert client.post(url, {**data, 'clear_client_secret': 'on'}).status_code == REDIRECT_STATUS
    config.refresh_from_db()
    assert (config.issuer, config.client_id) == (data['issuer'], data['client_id'])
    assert config.client_secret == ''


@pytest.mark.django_db
def test_stale_configuration_form_cannot_overwrite_a_new_client(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep the new client and its secret together when an older save finishes later."""
    config = _config()
    config.save()
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )

    def discover_after_client_change(_issuer: str) -> dict[str, object]:
        config.client_id = 'new-client'
        config.client_secret = 'new-secret'  # noqa: S105 - test fixture
        config.save(update_fields=['client_id', 'client_secret', 'last_updated'])
        return _metadata()

    monkeypatch.setattr(oidc, 'discover', discover_after_client_change)
    response = client.post(
        reverse('management:oidc_authentication'),
        {'enabled': 'on', 'issuer': ISSUER, 'client_id': CLIENT_ID, 'scopes': 'openid email'},
    )

    assert response.status_code == OK_STATUS
    assert response.context['form'].non_field_errors()
    config.refresh_from_db()
    assert config.client_id == 'new-client'
    assert config.client_secret == 'new-secret'  # noqa: S105 - test fixture


@pytest.mark.django_db
def test_configuration_page_recovers_an_unreadable_secret(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """An administrator can disable sign-in or replace an unreadable secret."""
    config = _config()
    config.save()
    old_secret = config.client_secret
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )
    url = reverse('management:oidc_authentication')
    data = {'issuer': ISSUER, 'client_id': CLIENT_ID, 'scopes': 'openid email'}

    with monkeypatch.context() as patch:
        patch.setattr(encrypted_fields, 'decrypt_app_secret', Mock(side_effect=RuntimeError('Secret unreadable')))
        response = client.get(url)
        assert response.status_code == OK_STATUS
        assert old_secret not in response.text
        assert client.post(url, data).status_code == REDIRECT_STATUS

    config.refresh_from_db()
    assert not config.enabled
    assert config.client_secret == old_secret

    replacement = {**data, 'enabled': 'on', 'client_secret': 'replacement'}
    with monkeypatch.context() as patch:
        patch.setattr(encrypted_fields, 'encrypt_app_secret', Mock(side_effect=RuntimeError('Backend unavailable')))
        patch.setattr(oidc, 'discover', lambda _issuer: _metadata())
        response = client.post(url, replacement)
        assert response.status_code == OK_STATUS
        assert 'client_secret' in response.context['form'].errors

    config.refresh_from_db()
    assert not config.enabled
    assert config.client_secret == old_secret

    with monkeypatch.context() as patch:
        patch.setattr(encrypted_fields, 'decrypt_app_secret', Mock(side_effect=RuntimeError('Secret unreadable')))
        patch.setattr(oidc, 'discover', lambda _issuer: _metadata())
        assert client.post(url, replacement).status_code == REDIRECT_STATUS

    config.refresh_from_db()
    assert config.enabled
    assert config.client_secret == 'replacement'  # noqa: S105 - test fixture


@pytest.mark.django_db
def test_backend_get_user_rejects_a_disabled_account() -> None:
    """Session re-authentication must drop accounts disabled after login."""
    user = TrustpointUser.objects.create_user('alice')
    backend = OidcBackend()

    assert backend.get_user(user.pk) == user

    user.is_active = False
    user.save(update_fields=['is_active'])
    assert backend.get_user(user.pk) is None


@pytest.mark.django_db
def test_profile_details_cannot_change_the_sso_link(client: Client) -> None:
    """The self-service profile form must not expose the administrator-managed identity link."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    user = TrustpointUser.objects.create_user('alice')
    user.oidc_issuer = ISSUER
    user.oidc_subject = 'subject-1'
    user.save()
    client.force_login(user)

    response = client.post(
        reverse('users:profile_details'),
        {
            'first_name': 'Alice',
            'last_name': '',
            'email': '',
            'oidc_subject': 'forged-subject',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert user.oidc_subject == 'subject-1'


@pytest.mark.django_db
@pytest.mark.parametrize(
    ('route', 'form_class', 'data'),
    [
        ('users:profile_details', TrustpointUserDetailsForm, {'first_name': 'Alice'}),
        (
            'users:profile',
            TrustpointUserProfileForm,
            {
                'first_name': 'Alice',
                'language': 'en',
                'timezone': 'UTC',
                'date_format': '6',
                'theme': 'dark',
                'view_mode': 'standard',
            },
        ),
        (
            'users:profile_password',
            TrustpointPasswordChangeForm,
            {
                'old_password': 'local-password',
                'new_password1': 'NewTestPass456!',
                'new_password2': 'NewTestPass456!',
            },
        ),
    ],
)
def test_profile_preserves_an_unlink_during_save(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
    route: str,
    form_class: type[TrustpointUserDetailsForm | TrustpointUserProfileForm | TrustpointPasswordChangeForm],
    data: dict[str, str],
) -> None:
    """An administrator's unlink must survive a profile update loaded before it."""
    user = TrustpointUser.objects.create_user(
        'alice',
        password='local-password',  # noqa: S106 - test fixture
        oidc_issuer=ISSUER,
        oidc_subject='subject-1',
    )
    client.force_login(user)
    original_clean = form_class.clean

    def unlink_during_form_validation(
        form: TrustpointUserDetailsForm | TrustpointUserProfileForm | TrustpointPasswordChangeForm,
    ) -> dict[str, object] | None:
        TrustpointUser.objects.filter(pk=user.pk).update(oidc_issuer='', oidc_subject='')
        return original_clean(form)

    monkeypatch.setattr(form_class, 'clean', unlink_during_form_validation)
    response = client.post(reverse(route), data)

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert (user.oidc_issuer, user.oidc_subject) == ('', '')


@pytest.mark.django_db
def test_admin_details_links_a_subject_to_the_enabled_issuer(client: Client) -> None:
    """An administrator can bind a user to the configured provider."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice')
    client.force_login(admin)

    response = client.post(
        reverse('management:user_details', kwargs={'pk': user.pk}),
        {
            'first_name': 'Alice',
            'last_name': '',
            'email': '',
            'oidc_subject': 'subject-1',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert user.oidc_issuer == ISSUER
    assert user.oidc_subject == 'subject-1'


@pytest.mark.django_db
def test_admin_details_rejects_a_duplicate_subject(client: Client) -> None:
    """A subject already linked to another account must show a form error, not crash."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    first = TrustpointUser.objects.create_user('first')
    first.oidc_issuer = ISSUER
    first.oidc_subject = 'taken'
    first.save()
    second = TrustpointUser.objects.create_user('second')
    client.force_login(admin)

    response = client.post(
        reverse('management:user_details', kwargs={'pk': second.pk}),
        {
            'first_name': '',
            'last_name': '',
            'email': '',
            'oidc_subject': 'taken',
        },
    )

    assert response.status_code == OK_STATUS
    assert 'oidc_subject' in response.context['form'].errors
    second.refresh_from_db()
    assert second.oidc_subject == ''


@pytest.mark.django_db
def test_admin_details_keeps_the_bound_issuer_when_the_subject_is_unchanged(client: Client) -> None:
    """Editing unrelated fields must not move the account to the currently configured issuer."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice')
    user.oidc_issuer = 'https://old-idp.example'
    user.oidc_subject = 'subject-1'
    user.save()
    client.force_login(admin)

    response = client.post(
        reverse('management:user_details', kwargs={'pk': user.pk}),
        {
            'first_name': 'Alice',
            'last_name': '',
            'email': '',
            'oidc_subject': 'subject-1',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert user.first_name == 'Alice'
    assert user.oidc_issuer == 'https://old-idp.example'


@pytest.mark.django_db
def test_configuration_page_enables_a_provider_after_discovery(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enabling verifies discovery and stores the issuer exactly as entered."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )
    monkeypatch.setattr(oidc, 'discover', lambda issuer: {**_metadata(), 'issuer': issuer})

    response = client.post(
        reverse('management:oidc_authentication'),
        {
            'enabled': 'on',
            'issuer': ISSUER + '/',
            'client_id': CLIENT_ID,
            'client_secret': 'client-secret',
            'scopes': 'openid email',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    config = OidcAuthenticationConfig.objects.get(pk=1)
    assert config.enabled is True
    assert config.issuer == ISSUER + '/'
    assert config.client_secret == 'client-secret'  # noqa: S105 - test fixture


@pytest.mark.django_db
def test_configuration_page_refuses_to_enable_when_discovery_fails(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unreachable provider must not be enabled."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )

    def fail(_issuer: str) -> dict[str, str]:
        message = 'unreachable'
        raise oidc.OidcError(message)

    monkeypatch.setattr(oidc, 'discover', fail)

    response = client.post(
        reverse('management:oidc_authentication'),
        {
            'enabled': 'on',
            'issuer': ISSUER,
            'client_id': CLIENT_ID,
            'client_secret': 'client-secret',
            'scopes': 'openid email',
        },
    )

    assert response.status_code == OK_STATUS
    assert 'issuer' in response.context['form'].errors
    assert not OidcAuthenticationConfig.objects.filter(enabled=True).exists()


@pytest.mark.django_db
def test_oidc_session_is_not_forced_to_change_a_password(client: Client) -> None:
    """Password rotation only applies to local password logins."""
    user = TrustpointUser.objects.create_user('alice', password='local-password')  # noqa: S106 - test fixture
    user.must_change_password = True
    user.save(update_fields=['must_change_password'])
    config = _config()
    config.save()
    _force_oidc_login(client, user, config)

    assert client.get(reverse('users:profile')).status_code == OK_STATUS


@pytest.mark.django_db
def test_oidc_session_is_not_sent_to_the_otp_page(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The identity provider owns the second factor for single sign-on sessions."""
    user = TrustpointUser.objects.create_user('alice', password='local-password')  # noqa: S106 - test fixture
    config = _config()
    config.save()
    _force_oidc_login(client, user, config)
    monkeypatch.setattr('users.middleware.PasswordPolicy.is_otp_required', staticmethod(lambda: True))

    assert client.get(reverse('users:profile')).status_code == OK_STATUS


@pytest.mark.django_db
def test_admin_details_keeps_a_concurrent_unlink(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Editing unrelated fields must not write a stale identity link back."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    client.force_login(admin)
    original_clean = TrustpointUserSsoLinkForm.clean

    def unlink_during_validation(form: TrustpointUserSsoLinkForm) -> dict[str, object] | None:
        TrustpointUser.objects.filter(pk=user.pk).update(oidc_issuer='', oidc_subject='')
        return original_clean(form)

    monkeypatch.setattr(TrustpointUserSsoLinkForm, 'clean', unlink_during_validation)
    response = client.post(
        reverse('management:user_details', kwargs={'pk': user.pk}),
        {
            'first_name': 'Alice',
            'last_name': '',
            'email': '',
            'oidc_subject': 'subject-1',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert user.first_name == 'Alice'
    assert (user.oidc_issuer, user.oidc_subject) == ('', '')


@pytest.mark.django_db
def test_role_change_keeps_a_concurrent_unlink(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Changing a role must not write a stale identity link back."""
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice')
    user.oidc_issuer = ISSUER
    user.oidc_subject = 'subject-1'
    user.save()
    client.force_login(admin)
    original_clean = TrustpointUserRoleForm.clean

    def unlink_during_validation(form: TrustpointUserRoleForm) -> dict[str, object] | None:
        TrustpointUser.objects.filter(pk=user.pk).update(oidc_issuer='', oidc_subject='')
        return original_clean(form)

    monkeypatch.setattr(TrustpointUserRoleForm, 'clean', unlink_during_validation)
    response = client.post(
        reverse('management:change_role', kwargs={'pk': user.pk}),
        {'role': str(user.role_id), 'organization': ''},
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert (user.oidc_issuer, user.oidc_subject) == ('', '')


@pytest.mark.django_db
def test_admin_details_clears_a_link(client: Client) -> None:
    """Clearing the subject removes both the subject and the issuer binding."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    client.force_login(admin)

    response = client.post(
        reverse('management:user_details', kwargs={'pk': user.pk}),
        {'first_name': '', 'last_name': '', 'email': '', 'oidc_subject': ''},
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert (user.oidc_issuer, user.oidc_subject) == ('', '')


def test_jwks_download_stops_at_response_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """Signing-key discovery uses the same bounded reader as other OIDC responses."""
    client = oidc._jwk_client(JWKS_URI)  # noqa: SLF001 - exercise the production key client
    response = Mock(status_code=200)
    response.iter_content.return_value = iter((b'large response',))
    stream = Mock()
    stream.__enter__ = Mock(return_value=response)
    stream.__exit__ = Mock(return_value=False)
    fetch = Mock(return_value=stream)
    monkeypatch.setattr(oidc, 'MAX_OIDC_RESPONSE_BYTES', 2)
    monkeypatch.setattr(oidc.requests, 'get', fetch)

    with pytest.raises(pyjwt.PyJWKClientConnectionError, match='could not be loaded'):
        client.fetch_data()
    assert fetch.call_args.kwargs['stream'] is True
    assert fetch.call_args.kwargs['allow_redirects'] is False
    response.close.assert_called_once()


@pytest.mark.django_db
@pytest.mark.parametrize(
    ('groups', 'maps'),
    [('auditors', True), (['auditors'], True), (['auditors', 1], False), (['other'], False), ({'auditors'}, False)],
)
def test_role_from_claims_requires_one_mapped_group(groups: object, *, maps: bool) -> None:
    """Only group claims naming exactly one mapped Trustpoint role grant that role."""
    config = _config()
    config.role_mapping = {'auditors': 'Security Auditor'}
    role = Group.objects.create(name='Security Auditor')

    if maps:
        assert oidc.role_from_claims(config, {'groups': groups}) == role
    else:
        with pytest.raises(oidc.OidcError):
            oidc.role_from_claims(config, {'groups': groups})


@pytest.mark.django_db
def test_role_from_claims_denies_two_matched_roles() -> None:
    """An ambiguous mapping must not pick a privilege level on its own."""
    config = _config()
    config.role_mapping = {'auditors': 'Security Auditor', 'admins': 'Admin'}
    Group.objects.create(name='Security Auditor')
    Group.objects.create(name='Admin')

    with pytest.raises(oidc.OidcError):
        oidc.role_from_claims(config, {'groups': ['auditors', 'admins']})


@pytest.mark.parametrize('mapping', [False, ['auditors'], {'auditors': ['Admin']}])
def test_role_from_claims_denies_a_malformed_mapping(mapping: object) -> None:
    """A malformed stored mapping must deny sign-in."""
    config = _config()
    config.role_mapping = mapping

    with pytest.raises(oidc.OidcError):
        oidc.role_from_claims(config, {'groups': ['auditors']})


@pytest.mark.django_db
def test_role_from_claims_denies_service_account_role() -> None:
    """A stored mapping cannot grant the reserved service account role."""
    config = _config()
    config.role_mapping = {'operators': BuiltinRole.get_service_group().name}

    with pytest.raises(oidc.OidcError):
        oidc.role_from_claims(config, {'groups': ['operators']})


def test_role_from_claims_is_optional_without_a_mapping() -> None:
    """Without a mapping the administrator-assigned Trustpoint role stays in force."""
    assert oidc.role_from_claims(_config(), {'groups': ['auditors']}) is None


@pytest.mark.django_db
def test_callback_grants_admin_only_in_the_sso_session(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """A lost provider group cannot leave the password sign-in with the mapped privileges."""
    OidcAuthenticationConfig.objects.create(
        pk=1,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        role_mapping={'admins': 'Admin'},
    )
    role = Group.objects.create(name='Admin')
    GroupProfile.objects.create(group=role, grants_staff=True, grants_superuser=True)
    user = TrustpointUser.objects.create_user(
        'alice',
        password='local-password',  # noqa: S106 - test fixture
        oidc_issuer=ISSUER,
        oidc_subject='subject-1',
    )
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    groups = ['admins']
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(groups=groups))
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response.status_code == REDIRECT_STATUS
    assert client.session[SESSION_KEY] == str(user.pk)
    user.refresh_from_db()
    assert user.role.name == BuiltinRole.DEVICE_OPERATOR
    assert not user.is_superuser
    assert client.get(reverse('management:oidc_authentication')).status_code == OK_STATUS

    client.logout()
    groups.clear()
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})
    assert response['Location'] == reverse('users:login')
    assert SESSION_KEY not in client.session

    response = client.post(reverse('users:login'), {'username': user.username, 'password': 'local-password'})
    assert response.status_code == REDIRECT_STATUS
    assert client.session[SESSION_KEY] == str(user.pk)
    response = client.get(reverse('management:oidc_authentication'))
    assert response.status_code == REDIRECT_STATUS
    assert not response.wsgi_request.user.is_superuser


@pytest.mark.django_db
def test_callback_denies_a_login_without_a_mapped_group(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """With a mapping configured, an unmapped identity gets no session."""
    OidcAuthenticationConfig.objects.create(
        pk=1,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        role_mapping={'auditors': 'Security Auditor'},
    )
    Group.objects.create(name='Security Auditor')
    TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(groups=['other']))
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response['Location'] == reverse('users:login')
    assert SESSION_KEY not in client.session


@pytest.mark.django_db
@pytest.mark.parametrize(
    'role_mapping',
    ['{"auditors": "Nope"}', '["auditors"]', '{"auditors": 1}', 'false', 'null', '[]', '{"g": "Service Account"}'],
)
def test_configuration_rejects_an_invalid_role_mapping(client: Client, role_mapping: str) -> None:
    """Only a JSON object of group names to existing Trustpoint roles may be saved."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )
    BuiltinRole.get_service_group()

    response = client.post(
        reverse('management:oidc_authentication'),
        {'issuer': ISSUER, 'client_id': CLIENT_ID, 'scopes': 'openid email', 'role_mapping': role_mapping},
    )

    assert response.status_code == OK_STATUS
    assert 'role_mapping' in response.context['form'].errors


@pytest.mark.django_db
def test_configuration_page_saves_a_valid_role_mapping(client: Client) -> None:
    """The provider page must persist the group claim and a valid role mapping."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )
    Group.objects.create(name='Security Auditor')

    response = client.post(
        reverse('management:oidc_authentication'),
        {
            'issuer': ISSUER,
            'client_id': CLIENT_ID,
            'scopes': 'openid email',
            'groups_claim': 'roles',
            'role_mapping': '{"auditors": "Security Auditor"}',
            'sync_mapped_role': 'on',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    config = OidcAuthenticationConfig.objects.get(pk=1)
    assert config.groups_claim == 'roles'
    assert config.role_mapping == {'auditors': 'Security Auditor'}
    assert config.sync_mapped_role is True


@pytest.mark.django_db
def test_configuration_requires_a_mapping_when_syncing_the_stored_role(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stored-role sync requires at least one group-to-role mapping."""
    client.force_login(
        TrustpointUser.objects.create_superuser('admin', password='admin-password'),  # noqa: S106 - test fixture
    )
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())

    response = client.post(
        reverse('management:oidc_authentication'),
        {
            'enabled': 'on',
            'issuer': ISSUER,
            'client_id': CLIENT_ID,
            'client_secret': 'client-secret',
            'scopes': 'openid email',
            'role_mapping': '{}',
            'sync_mapped_role': 'on',
        },
    )

    assert response.status_code == OK_STATUS
    assert 'sync_mapped_role' in response.context['form'].errors


@pytest.mark.django_db
def test_callback_limits_the_sso_session_without_demoting_the_last_admin(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A lower mapped role replaces the session grants and preserves local administrator access."""
    OidcAuthenticationConfig.objects.create(
        pk=1,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        role_mapping={'operators': 'Device Operator'},
    )
    role = Group.objects.create(name='Device Operator')
    role.permissions.add(Permission.objects.get(content_type__app_label='users', codename='view_audit_log'))
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    admin.oidc_issuer = ISSUER
    admin.oidc_subject = 'subject-admin'
    admin.save()
    admin.role.permissions.add(Permission.objects.get(content_type__app_label='users', codename='manage_users'))
    admin.user_permissions.add(Permission.objects.get(content_type__app_label='users', codename='manage_cas'))
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(
        oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(sub='subject-admin', groups=['operators'])
    )
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response.status_code == REDIRECT_STATUS
    response = client.get(reverse('users:profile_role'))
    assert response.status_code == OK_STATUS
    assert role.name.encode() in response.content
    session_user = response.wsgi_request.user
    assert async_to_sync(response.wsgi_request.auser)() is session_user
    assert session_user.is_authenticated
    assert not session_user.is_superuser
    assert not session_user.is_staff
    assert session_user.has_perm(AppPermissions.VIEW_AUDIT_LOG)
    assert not session_user.has_perm(AppPermissions.MANAGE_USERS)
    assert not session_user.has_perm(AppPermissions.MANAGE_CAS)
    admin.refresh_from_db()
    assert admin.role.name == BuiltinRole.ADMIN
    assert admin.is_superuser

    role.delete()
    response = client.get(reverse('users:profile_role'))
    assert response.status_code == REDIRECT_STATUS
    assert SESSION_KEY not in client.session


@pytest.mark.django_db
def test_admin_details_handles_a_concurrent_duplicate_subject(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """The database constraint backstop must show a form error, not a 500."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    TrustpointUser.objects.create_user('first', oidc_issuer=ISSUER, oidc_subject='taken')
    second = TrustpointUser.objects.create_user('second')
    client.force_login(admin)

    def skip_the_form_check(form: TrustpointUserSsoLinkForm) -> str:
        form.instance.oidc_issuer = ISSUER
        return 'taken'

    monkeypatch.setattr(TrustpointUserSsoLinkForm, 'clean_oidc_subject', skip_the_form_check)
    response = client.post(
        reverse('management:user_details', kwargs={'pk': second.pk}),
        {'first_name': '', 'last_name': '', 'email': '', 'oidc_subject': 'taken'},
    )

    assert response.status_code == OK_STATUS
    assert 'oidc_subject' in response.context['form'].errors
    second.refresh_from_db()
    assert second.oidc_subject == ''


@pytest.mark.django_db
def test_mapped_session_role_cannot_be_persisted_from_the_profile(client: Client) -> None:
    """The profile form must not turn a session-only SSO role into a stored role."""
    role = Group.objects.create(name='Admin')
    GroupProfile.objects.create(group=role, grants_staff=True, grants_superuser=True)
    config = _config()
    config.role_mapping = {'admins': 'Admin'}
    config.save()
    user = TrustpointUser.objects.create_user('alice', password='local-password')  # noqa: S106 - test fixture
    stored_role_id = user.role_id
    _force_oidc_login(client, user, config, role)

    response = client.post(
        reverse('users:profile'),
        {
            'first_name': 'Alice',
            'last_name': '',
            'email': '',
            'role': str(role.pk),
            'organization': '',
            'language': 'en',
            'timezone': 'UTC',
            'date_format': '6',
            'theme': 'dark',
            'view_mode': 'standard',
        },
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert user.role_id == stored_role_id
    assert not user.is_superuser


@pytest.mark.django_db
@pytest.mark.parametrize(
    'change',
    [
        {'enabled': False},
        {'issuer': 'https://new-idp.example.com'},
        {'client_id': 'other-client'},
        {'groups_claim': 'different_groups'},
        {'role_mapping': {}},
        {'role_mapping': {'other-admins': 'Admin'}},
    ],
)
def test_existing_sso_session_requires_the_current_configuration(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, object],
) -> None:
    """Changes to the client or group policy end existing SSO sessions."""
    role = Group.objects.create(name='Admin')
    GroupProfile.objects.create(group=role, grants_staff=True, grants_superuser=True)
    config = _config()
    config.role_mapping = {'admins': 'Admin', 'other-admins': 'Admin'}
    config.save()
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(
        oidc,
        'validate_id_token',
        lambda *_args, **_kwargs: _claims(groups=['admins']),
    )
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})
    assert response.status_code == REDIRECT_STATUS
    assert client.session[SESSION_KEY] == str(user.pk)

    OidcAuthenticationConfig.objects.filter(pk=1).update(**change)

    response = client.get(reverse('users:profile'))
    assert response.status_code == REDIRECT_STATUS
    assert SESSION_KEY not in client.session


@pytest.mark.django_db
@pytest.mark.parametrize(
    ('next_url', 'expected'),
    [('https://evil.example/', reverse('home:index')), ('/users/profile/', '/users/profile/')],
)
def test_callback_restricts_the_post_login_redirect(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
    next_url: str,
    expected: str,
) -> None:
    """A hostile next value is dropped; a local one is kept."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims())

    assert client.get(reverse('users:oidc_login'), {'next': next_url}).status_code == REDIRECT_STATUS
    state = _pending_state(client)
    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert response['Location'] == expected


@pytest.mark.usefixtures('patch_jwks')
def test_unsigned_token_is_rejected() -> None:
    """An alg=none token must never be accepted."""
    token = pyjwt.encode(_claims(), key='', algorithm='none')

    with pytest.raises(oidc.OidcError):
        oidc.validate_id_token(_config(), _metadata(), token, NONCE)


def test_missing_ca_bundle_is_reported_as_a_login_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A broken TLS trust path must not surface as a server error."""
    monkeypatch.setattr(oidc.requests, 'get', Mock(side_effect=OSError('missing bundle')))
    with pytest.raises(oidc.OidcError):
        oidc.discover(ISSUER)

    monkeypatch.setattr(oidc, '_jwk_client', Mock(side_effect=OSError('missing bundle')))
    with pytest.raises(oidc.OidcError):
        oidc.validate_id_token(_config(), _metadata(), 'token', NONCE)


@pytest.mark.django_db
@pytest.mark.usefixtures('provider_claims')
def test_admin_revokes_active_and_pending_sso_sessions(client: Client) -> None:
    """Revocation affects all SSO browsers and leaves local sign-in available."""
    _config().save()
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    revoke_url = reverse('management:revoke_oidc_sessions', args=[user.pk])
    browser, another_browser, pending, local = (Client() for _ in range(4))
    for session_client in (browser, another_browser, pending):
        assert session_client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
        if session_client is not pending:
            _finish_oidc_login(session_client)
            assert session_client.session[SESSION_KEY] == str(user.pk)
    local.force_login(user)
    unauthorized = browser.post(revoke_url)
    assert unauthorized['Location'] == reverse('management:index')
    assert OidcBrowserSession.objects.filter(user=user).count() == 2

    client.force_login(TrustpointUser.objects.create_superuser('admin'))
    assert client.get(revoke_url).status_code == HTTPStatus.METHOD_NOT_ALLOWED
    assert client.post(revoke_url).status_code == REDIRECT_STATUS
    user.save()

    for session_client in (browser, another_browser):
        assert session_client.get(reverse('users:profile')).status_code == REDIRECT_STATUS
        assert SESSION_KEY not in session_client.session
    _finish_oidc_login(pending)
    assert SESSION_KEY not in pending.session
    assert local.get(reverse('users:profile')).status_code == OK_STATUS

    assert browser.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    _finish_oidc_login(browser)
    assert browser.session[SESSION_KEY] == str(user.pk)


@pytest.mark.django_db
@pytest.mark.usefixtures('patch_jwks')
def test_backchannel_logout_revokes_matching_session_and_blocks_late_callback(
    client: Client, signing_key: rsa.RSAPrivateKey, provider_claims: Mock
) -> None:
    """A session logout affects only the matching IdP session, including callbacks in flight."""
    _config().save()
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    other, pending = Client(), Client()
    provider_claims.side_effect = [_claims(sid='first'), _claims(sid='second'), _claims(sid='first')]
    for browser in (client, other, pending):
        assert browser.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
        if browser is not pending:
            _finish_oidc_login(browser)
            assert browser.session[SESSION_KEY] == str(user.pk)

    token = _logout_token(signing_key, sid='first', sub=None)
    assert _post_logout_token(token) == OK_STATUS
    assert _post_logout_token(token) == OK_STATUS
    assert client.get(reverse('users:profile')).status_code == REDIRECT_STATUS
    assert SESSION_KEY not in client.session
    assert other.get(reverse('users:profile')).status_code == OK_STATUS
    _finish_oidc_login(pending)
    assert SESSION_KEY not in pending.session


@pytest.mark.django_db
@pytest.mark.usefixtures('patch_jwks', 'provider_claims')
def test_backchannel_subject_logout_preserves_newer_sign_ins(client: Client, signing_key: rsa.RSAPrivateKey) -> None:
    """Subject-only logout covers the user's earlier sessions across browser instances."""
    _config().save()
    TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    other, newer = Client(), Client()
    for browser in (client, other):
        assert browser.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
        _finish_oidc_login(browser)
        assert SESSION_KEY in browser.session

    token = _logout_token(signing_key)
    assert _post_logout_token(token) == OK_STATUS
    for browser in (client, other):
        assert browser.get(reverse('users:profile')).status_code == REDIRECT_STATUS
        assert SESSION_KEY not in browser.session
    assert newer.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    _finish_oidc_login(newer)
    assert _post_logout_token(token) == OK_STATUS
    assert newer.get(reverse('users:profile')).status_code == OK_STATUS


@pytest.mark.usefixtures('patch_jwks')
@pytest.mark.parametrize(
    'overrides',
    [
        {'nonce': NONCE},
        {'aud': 'other-client'},
        {'iss': 'https://other.example'},
        {'exp': None},
        {'iat': int(time.time()) - 3600},
        {'jti': None},
        {'sub': None},
        {'sid': ''},
        {'events': {oidc.BACKCHANNEL_LOGOUT_EVENT: []}},
    ],
)
def test_invalid_logout_claims_are_rejected(signing_key: rsa.RSAPrivateKey, overrides: dict[str, object]) -> None:
    """Only a current logout token for this client can revoke access."""
    with pytest.raises(oidc.OidcError):
        oidc.validate_logout_token(_config(), _metadata(), _logout_token(signing_key, **overrides))


@pytest.mark.django_db
@pytest.mark.parametrize('denial', ['group-removed', 'account-disabled'])
def test_expired_sso_access_is_rechecked_before_serving_a_page(
    client: Client, provider_claims: Mock, denial: str
) -> None:
    """A provider denial or changed group prevents access after the 15-minute window."""
    admin = Group.objects.create(name='Admin')
    GroupProfile.objects.create(group=admin, grants_staff=True, grants_superuser=True)
    config = _config()
    config.role_mapping = {'admins': 'Admin'}
    config.save()
    TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    provider_claims.side_effect = [_claims(groups=['admins']), _claims(groups=['operators'])]
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    _finish_oidc_login(client)
    profile_url = reverse('users:profile')
    assert client.get(profile_url).wsgi_request.user.is_superuser
    OidcBrowserSession.objects.filter(pk=client.session[OIDC_BROWSER_SESSION_KEY]).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )

    response = client.get(profile_url)
    assert response.status_code == REDIRECT_STATUS
    assert urlsplit(response['Location']).path == reverse('users:oidc_login')
    assert SESSION_KEY not in client.session
    assert client.get(response['Location']).status_code == REDIRECT_STATUS
    if denial == 'account-disabled':
        callback = client.get(
            reverse('users:oidc_callback'), {'state': _pending_state(client), 'error': 'login_required'}
        )
        assert callback.status_code == REDIRECT_STATUS
    else:
        _finish_oidc_login(client)
    assert SESSION_KEY not in client.session


@pytest.mark.django_db
@pytest.mark.parametrize('returning_subject', ['subject-1', 'subject-2'])
def test_expired_sso_access_requires_a_fresh_decision_for_the_same_account(
    client: Client, provider_claims: Mock, returning_subject: str
) -> None:
    """Automatic renewal requires the same linked account even when both hold the mapped role."""
    admin = Group.objects.create(name='Admin')
    GroupProfile.objects.create(group=admin, grants_staff=True, grants_superuser=True)
    config = _config()
    config.role_mapping = {'admins': 'Admin'}
    config.save()
    alice = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    bob = TrustpointUser.objects.create_user('bob', oidc_issuer=ISSUER, oidc_subject='subject-2')
    provider_claims.side_effect = [_claims(groups=['admins']), _claims(groups=['admins'], sub=returning_subject)]
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    _finish_oidc_login(client)
    profile_url = reverse('users:profile')
    assert client.get(profile_url).status_code == OK_STATUS
    OidcBrowserSession.objects.filter(pk=client.session[OIDC_BROWSER_SESSION_KEY]).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )

    response = client.get(profile_url)
    assert response.status_code == REDIRECT_STATUS
    assert urlsplit(response['Location']).path == reverse('users:oidc_login')
    assert SESSION_KEY not in client.session
    assert client.get(response['Location']).status_code == REDIRECT_STATUS
    _finish_oidc_login(client)
    if returning_subject == alice.oidc_subject:
        assert client.session[SESSION_KEY] == str(alice.pk)
        assert client.get(profile_url).status_code == OK_STATUS
    else:
        assert SESSION_KEY not in client.session
        assert not OidcBrowserSession.objects.filter(user=bob).exists()


@pytest.mark.django_db
@pytest.mark.usefixtures('provider_claims')
def test_expired_sso_form_returns_to_sign_in_with_retry_notice(client: Client) -> None:
    """An expired form submission leads to a usable page without replaying the action."""
    config = _config()
    config.save()
    admin = TrustpointUser.objects.create_superuser('admin')
    target = TrustpointUser.objects.create_user('target')
    _force_oidc_login(client, admin, config)
    OidcBrowserSession.objects.filter(pk=client.session[OIDC_BROWSER_SESSION_KEY]).update(expires_at=timezone.now())

    response = client.post(reverse('management:revoke_oidc_sessions', args=[target.pk]), follow=True)

    assert response.status_code == OK_STATUS
    assert response.redirect_chain == [(f'{reverse("users:login")}?oidc_retry=1', REDIRECT_STATUS)]
    assert b'Sign in again and retry the action.' in response.content
    target.refresh_from_db()
    assert target.oidc_sessions_revoked_at is None


@pytest.mark.django_db
@pytest.mark.usefixtures('provider_claims')
def test_pending_sso_renewal_cannot_replace_a_new_explicit_sign_in(client: Client) -> None:
    """Finishing a renewal from another tab cannot switch the browser's active account."""
    config = _config()
    config.save()
    alice = TrustpointUser.objects.create_user('alice')
    bob = TrustpointUser.objects.create_user('bob')
    _force_oidc_login(client, alice, config)
    OidcBrowserSession.objects.filter(pk=client.session[OIDC_BROWSER_SESSION_KEY]).update(expires_at=timezone.now())
    renewal = client.get(reverse('users:profile'))
    client.get(renewal['Location'])
    state = _pending_state(client)
    client.force_login(bob)

    client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    assert client.session[SESSION_KEY] == str(bob.pk)


@pytest.mark.django_db
@pytest.mark.usefixtures('patch_jwks')
@pytest.mark.parametrize('callback_first', [False, True])
def test_backchannel_subject_logout_blocks_a_late_callback(
    signing_key: rsa.RSAPrivateKey, provider_claims: Mock, callback_first: bool
) -> None:
    """A subject-only logout covers a previously started sign-in on either side of commit."""
    _config().save()
    TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    pending = Client()
    assert pending.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    token = _logout_token(signing_key, sub='subject-1', iat=int(time.time()) - 1)
    # The token exchange mints a newer iat, but the login itself started before the logout.
    provider_claims.side_effect = [_claims(sub='subject-1', iat=int(time.time()))]
    if callback_first:
        _finish_oidc_login(pending)
        assert SESSION_KEY in pending.session
    assert _post_logout_token(token) == OK_STATUS
    if callback_first:
        assert pending.get(reverse('users:profile')).status_code == REDIRECT_STATUS
    else:
        _finish_oidc_login(pending)
    assert SESSION_KEY not in pending.session


@pytest.mark.django_db
def test_sign_in_audit_records_outcome_and_effective_role(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """A successful federated login records the outcome and both stored and effective roles."""
    OidcAuthenticationConfig.objects.create(
        pk=1,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        role_mapping={'admins': 'Admin'},
    )
    Group.objects.create(name='Admin')
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(groups=['admins']))
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)

    client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'})

    sign_in = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_SIGN_IN_SUCCEEDED)
    assert sign_in.actor == user
    assert sign_in.details['outcome'] == 'success'
    assert sign_in.details['subject'] != 'subject-1'
    assert sign_in.details['effective_role'] == 'Admin'
    assert sign_in.details['stored_role'] == BuiltinRole.DEVICE_OPERATOR
    assert sign_in.details['role_source'] == 'identity_provider'
    assert AuditLog.objects.filter(target_object_id=str(user.pk), details__issuer=ISSUER).count() == 1


@pytest.mark.django_db
def test_unverified_callback_failure_is_not_audited(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """A junk code never proves an identity, so it must not append permanent audit rows."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())

    def fail(*_args: object, **_kwargs: object) -> str:
        raise oidc.OidcError('The identity provider rejected the sign-in request.')

    monkeypatch.setattr(oidc, 'fetch_id_token', fail)
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)

    response = client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'junk'})

    assert response.status_code == REDIRECT_STATUS
    assert not AuditLog.objects.filter(operation_type=AuditLog.OperationType.OIDC_SIGN_IN_FAILED).exists()


@pytest.mark.django_db
def test_failed_sign_in_audit_records_the_reason(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    """An unlinked identity is recorded as a failed sign-in without storing the raw subject."""
    issuer_limit = OidcAuthenticationConfig._meta.get_field('issuer').max_length
    assert issuer_limit is not None
    issuer = ISSUER + '/' + 'x' * (issuer_limit - len(ISSUER) - 1)
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=issuer, client_id=CLIENT_ID)
    monkeypatch.setattr(oidc, 'discover', lambda _issuer: _metadata())
    monkeypatch.setattr(oidc, 'fetch_id_token', lambda *_args, **_kwargs: 'id-token')
    monkeypatch.setattr(oidc, 'validate_id_token', lambda *_args, **_kwargs: _claims(sub='unknown'))
    assert client.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
    state = _pending_state(client)

    assert client.get(reverse('users:oidc_callback'), {'state': state, 'code': 'code'}).status_code == REDIRECT_STATUS

    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_SIGN_IN_FAILED)
    assert entry.actor is None
    assert entry.details['issuer'] == issuer
    assert len(entry.target_display) == AuditLog._meta.get_field('target_display').max_length
    assert entry.details['outcome'] == 'failure'
    assert 'No active Trustpoint account' in entry.details['reason']
    assert entry.details['subject'] != 'unknown'


@pytest.mark.django_db
def test_identity_link_change_is_audited_and_revokes_sessions(client: Client) -> None:
    """Linking an identity records the administrator, the change, and the resulting revocation."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice')
    client.force_login(admin)

    client.post(
        reverse('management:user_details', kwargs={'pk': user.pk}),
        {'first_name': '', 'last_name': '', 'email': '', 'oidc_subject': 'subject-1'},
    )

    link = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_IDENTITY_LINK_CHANGED)
    assert link.actor == admin
    assert link.target_object_id == str(user.pk)
    assert link.details['action'] == 'linked'
    assert link.details['subject_after'] != 'subject-1'
    revocation = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED)
    assert revocation.sequence < link.sequence
    assert revocation.details['reason'] == 'identity_link_changed'
    assert revocation.actor == admin


@pytest.mark.django_db
def test_profile_details_do_not_audit_a_concurrent_identity_edit(
    client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Saving unrelated details preserves the identity written after the form loaded."""
    admin = TrustpointUser.objects.create_superuser('admin')
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='original')
    client.force_login(admin)
    clean_subject = TrustpointUserSsoLinkForm.clean_oidc_subject

    def update_link_while_cleaning(form: TrustpointUserSsoLinkForm) -> str:
        """Simulate another save after the form has read the original identity."""
        subject = clean_subject(form)
        TrustpointUser.objects.filter(pk=user.pk).update(oidc_subject='new')
        return subject

    monkeypatch.setattr(TrustpointUserSsoLinkForm, 'clean_oidc_subject', update_link_while_cleaning)
    response = client.post(
        reverse('management:user_details', kwargs={'pk': user.pk}),
        {'first_name': 'Alice', 'oidc_subject': 'original'},
    )

    assert response.status_code == REDIRECT_STATUS
    user.refresh_from_db()
    assert user.first_name == 'Alice'
    assert user.oidc_subject == 'new'
    assert not AuditLog.objects.filter(operation_type=AuditLog.OperationType.OIDC_IDENTITY_LINK_CHANGED).exists()


@pytest.mark.django_db
def test_admin_session_revocation_is_audited(client: Client) -> None:
    """An administrator ending a user's SSO sessions leaves an audit entry with the actor."""
    OidcAuthenticationConfig.objects.create(pk=1, enabled=True, issuer=ISSUER, client_id=CLIENT_ID)
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    client.force_login(admin)

    client.post(reverse('management:revoke_oidc_sessions', args=[user.pk]))

    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED)
    assert entry.actor == admin
    assert entry.target_object_id == str(user.pk)
    assert entry.details['reason'] == 'administrator'


@pytest.mark.django_db
def test_administrators_need_sso_except_for_the_local_emergency_account(client: Client) -> None:
    """Local password login is limited to the designated emergency administrator."""
    OidcAuthenticationConfig.objects.create(
        pk=1,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        require_sso_for_admins=True,
        local_emergency_account='breakglass',
    )
    TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    TrustpointUser.objects.create_superuser('breakglass', password='local-password')  # noqa: S106 - test fixture
    TrustpointUser.objects.create_user('operator', password='local-password')  # noqa: S106 - test fixture

    blocked = Client().post(reverse('users:login'), {'username': 'admin', 'password': 'admin-password'})  # noqa: S106
    assert blocked.status_code == OK_STATUS
    assert SESSION_KEY not in blocked.client.session
    assert 'single sign-on' in str(blocked.context['form'].non_field_errors())

    emergency = Client().post(
        reverse('users:login'),
        {'username': 'breakglass', 'password': 'local-password'},  # noqa: S106
    )
    assert emergency.status_code == REDIRECT_STATUS
    assert emergency.client.session[SESSION_KEY]

    operator = Client().post(
        reverse('users:login'),
        {'username': 'operator', 'password': 'local-password'},  # noqa: S106
    )
    assert operator.status_code == REDIRECT_STATUS
    assert operator.client.session[SESSION_KEY]


@pytest.mark.django_db
def test_password_login_does_not_reveal_admin_usernames(client: Client) -> None:
    """A wrong password produces the same message for an administrator and an unknown user."""
    OidcAuthenticationConfig.objects.create(
        pk=1,
        enabled=True,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        require_sso_for_admins=True,
        local_emergency_account='breakglass',
    )
    TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture

    admin = client.post(reverse('users:login'), {'username': 'admin', 'password': 'wrong'})
    unknown = client.post(reverse('users:login'), {'username': 'nobody', 'password': 'wrong'})

    assert admin.status_code == OK_STATUS
    assert unknown.status_code == OK_STATUS
    assert str(admin.context['form'].non_field_errors()) == str(unknown.context['form'].non_field_errors())


@pytest.mark.django_db
def test_user_api_protects_the_emergency_username() -> None:
    """Ordinary account updates remain available without letting the emergency name drift."""
    admin = TrustpointUser.objects.create_superuser('admin')
    emergency = TrustpointUser.objects.create_superuser('breakglass')
    OidcAuthenticationConfig.objects.create(require_sso_for_admins=True, local_emergency_account=emergency.username)
    client = APIClient()
    client.force_authenticate(admin)
    url = reverse('users-detail', args=[emergency.pk])

    response = client.patch(url, {'username': 'renamed'}, format='json')
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert 'username' in response.data
    assert client.patch(url, {'first_name': 'Emergency'}, format='json').status_code == OK_STATUS
    emergency.refresh_from_db()
    assert emergency.username == 'breakglass'
    assert emergency.first_name == 'Emergency'


@pytest.mark.django_db
def test_emergency_account_cannot_be_removed_from_its_profile(client: Client) -> None:
    """Self-service account deletion must preserve the same local fallback."""
    TrustpointUser.objects.create_superuser('admin')
    emergency = TrustpointUser.objects.create_superuser('breakglass')
    OidcAuthenticationConfig.objects.create(require_sso_for_admins=True, local_emergency_account=emergency.username)
    client.force_login(emergency)

    response = client.post(reverse('users:profile_delete'))

    assert response.url == reverse('users:profile')
    assert TrustpointUser.objects.filter(pk=emergency.pk).exists()


@pytest.mark.django_db
@pytest.mark.usefixtures('patch_jwks', 'provider_claims')
def test_backchannel_logout_is_audited(signing_key: rsa.RSAPrivateKey) -> None:
    """A verified provider logout records the affected account and ended session count."""
    _config().save()
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')
    browsers = (Client(), Client())
    for browser in browsers:
        assert browser.get(reverse('users:oidc_login')).status_code == REDIRECT_STATUS
        _finish_oidc_login(browser)

    with CaptureQueriesContext(connection) as queries:
        assert _post_logout_token(_logout_token(signing_key)) == OK_STATUS

    if connection.features.has_select_for_update:
        table = OidcBrowserSession._meta.db_table
        assert any(table in query['sql'] and 'FOR UPDATE' in query['sql'] for query in queries)

    entry = AuditLog.objects.get(operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED)
    assert entry.actor is None
    assert entry.target_object_id == str(user.pk)
    assert entry.details['reason'] == 'provider_backchannel_logout'
    assert entry.details['revoked_sessions'] == len(browsers)
    assert not OidcBrowserSession.objects.filter(user=user).exists()


@pytest.mark.django_db
def test_reauthorization_does_not_add_a_sign_in_entry() -> None:
    """A 15-minute access recheck is not a new sign-in and must not fill the audit log."""
    config = _config()
    config.save()
    user = TrustpointUser.objects.create_user('alice', oidc_issuer=ISSUER, oidc_subject='subject-1')

    authorize_browser_session(config, _claims(), timezone.now())
    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.OIDC_SIGN_IN_SUCCEEDED).count() == 1

    authorize_browser_session(
        config,
        _claims(),
        timezone.now(),
        expected_identity=[user.pk, ISSUER, 'subject-1'],
    )

    assert AuditLog.objects.filter(operation_type=AuditLog.OperationType.OIDC_SIGN_IN_SUCCEEDED).count() == 1


@pytest.mark.django_db
def test_bootstrap_mode_does_not_query_the_operational_sso_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    """The bootstrap database has no SSO columns, so setup logins must not query them."""
    admin = TrustpointUser.objects.create_superuser('bootstrap-admin')
    monkeypatch.setattr(oidc.settings, 'TRUSTPOINT_IS_BOOTSTRAP', True)

    with CaptureQueriesContext(connection) as queries:
        assert oidc.local_login_allowed(admin)

    assert not queries


@pytest.mark.django_db
def test_administrators_cannot_obtain_or_use_human_api_tokens() -> None:
    """The shared password path and every bearer request enforce the SSO requirement."""
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    emergency = TrustpointUser.objects.create_superuser(
        'breakglass',
        password='local-password',  # noqa: S106 - test fixture
    )
    client = APIClient()
    token_url = reverse('token_obtain_pair')
    before = client.post(token_url, {'username': admin.username, 'password': 'admin-password'}, format='json')
    assert before.status_code == OK_STATUS

    OidcAuthenticationConfig.objects.create(
        pk=1,
        require_sso_for_admins=True,
        local_emergency_account=emergency.username,
    )

    blocked = client.post(token_url, {'username': admin.username, 'password': 'admin-password'}, format='json')
    assert blocked.status_code == HTTPStatus.UNAUTHORIZED
    client.credentials(HTTP_AUTHORIZATION=f'Bearer {before.data["access"]}')
    assert client.get(reverse('users-list')).status_code == HTTPStatus.UNAUTHORIZED

    client.credentials()
    allowed = client.post(token_url, {'username': emergency.username, 'password': 'local-password'}, format='json')
    assert allowed.status_code == OK_STATUS


@pytest.mark.django_db
def test_existing_local_administrator_session_ends_when_sso_becomes_required(client: Client) -> None:
    """Enabling the requirement also ends password sessions that predate it."""
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    emergency = TrustpointUser.objects.create_superuser(
        'breakglass',
        password='local-password',  # noqa: S106 - test fixture
    )
    client.force_login(admin, backend=INTERACTIVE_BACKEND)
    OidcAuthenticationConfig.objects.create(
        pk=1,
        require_sso_for_admins=True,
        local_emergency_account=emergency.username,
    )

    response = client.get(reverse('users:profile'))

    assert response.status_code == REDIRECT_STATUS
    assert SESSION_KEY not in client.session

    client.force_login(emergency, backend=INTERACTIVE_BACKEND)
    assert client.get(reverse('users:profile')).status_code == OK_STATUS


@pytest.mark.django_db
def test_management_views_protect_the_emergency_account(client: Client) -> None:
    """Deletion and role changes through user management keep the local fallback."""
    admin = TrustpointUser.objects.create_superuser('admin', password='admin-password')  # noqa: S106 - test fixture
    emergency = TrustpointUser.objects.create_superuser(
        'breakglass',
        password='local-password',  # noqa: S106 - test fixture
    )
    OidcAuthenticationConfig.objects.create(
        pk=1,
        require_sso_for_admins=True,
        local_emergency_account=emergency.username,
    )
    client.force_login(admin)
    other_role = Group.objects.create(name='Operator')

    assert client.post(reverse('management:delete_user', args=[emergency.pk])).status_code == REDIRECT_STATUS
    assert TrustpointUser.objects.filter(pk=emergency.pk).exists()
    assert (
        client.post(
            reverse('management:change_role', args=[emergency.pk]),
            {'role': str(other_role.pk), 'organization': ''},
        ).status_code
        == OK_STATUS
    )
    emergency.refresh_from_db()
    assert emergency.role.name == BuiltinRole.ADMIN


def test_discovery_rejects_an_oversized_response(monkeypatch: pytest.MonkeyPatch) -> None:
    """A provider cannot make the worker buffer an unbounded discovery body."""

    class LargeResponse:
        status_code = HTTPStatus.OK

        def iter_content(self, _chunk_size: int):
            yield b'x' * (oidc.MAX_OIDC_RESPONSE_BYTES + 1)

        def close(self) -> None:
            return None

    monkeypatch.setattr(oidc.requests, 'get', Mock(return_value=LargeResponse()))

    with pytest.raises(oidc.OidcError, match='too large'):
        oidc.discover('https://oversized.example')
