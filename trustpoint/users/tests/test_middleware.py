# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the password-change gate on browser sessions."""

from __future__ import annotations

from unittest.mock import Mock

from django.contrib.auth import BACKEND_SESSION_KEY
from django.contrib.sessions.backends.db import SessionStore
from django.core.exceptions import ValidationError
from django.test import RequestFactory

from users.middleware import (
    INTERACTIVE_BACKEND,
    ClientCertificateAuthenticationMiddleware,
    IdleSessionTimeoutMiddleware,
    PasswordChangeRequiredMiddleware,
    TrustpointAuthenticationMiddleware,
)
from users.models import TrustpointUser


def _request(path: str) -> object:
    request = RequestFactory().get(path)
    request.user = Mock(
        spec=TrustpointUser,
        is_authenticated=True,
        must_change_password=True,
        account_type=TrustpointUser.AccountType.HUMAN,
    )
    request.session = {BACKEND_SESSION_KEY: INTERACTIVE_BACKEND}
    return request


def test_must_change_password_does_not_block_logout() -> None:
    """A flagged user must still be able to end the session."""
    request = _request('/users/logout/')
    downstream = Mock(return_value='downstream')

    response = PasswordChangeRequiredMiddleware(downstream)(request)

    assert response == 'downstream'
    downstream.assert_called_once_with(request)


def test_must_change_password_still_blocks_other_paths() -> None:
    """The gate still applies to everything except the password page and logout."""
    request = _request('/devices/')
    downstream = Mock(return_value='downstream')

    response = PasswordChangeRequiredMiddleware(downstream)(request)

    assert response.status_code == 302
    assert response['Location'] == '/users/password-change-required/'
    downstream.assert_not_called()


def test_passwordless_certificate_session_is_not_trapped_in_password_change() -> None:
    """A human without a usable local password must not be sent to the password form."""
    request = _request('/devices/')
    request.user.has_usable_password.return_value = False
    downstream = Mock(return_value='downstream')

    response = PasswordChangeRequiredMiddleware(downstream)(request)

    assert response == 'downstream'
    downstream.assert_called_once_with(request)


def test_background_poll_does_not_end_the_oidc_session() -> None:
    """A dashboard fetch must not be signed out by the 15-minute recheck."""
    request = RequestFactory().get('/home/dashboard/', HTTP_ACCEPT='application/json')
    request.session = SessionStore()
    request.session['marker'] = 'present'

    response = TrustpointAuthenticationMiddleware._reauthorize(  # noqa: SLF001
        request,
        Mock(pk=1, oidc_issuer='https://idp.example', oidc_subject='subject'),
        0.0,
    )

    assert response.status_code == 401
    assert request.session.get('marker') == 'present'


def test_navigation_renews_the_oidc_session() -> None:
    """A top-level page load starts the provider renewal flow instead of a silent logout."""
    request = RequestFactory().get('/devices/', HTTP_ACCEPT='text/html')
    request.session = SessionStore()

    response = TrustpointAuthenticationMiddleware._reauthorize(  # noqa: SLF001
        request,
        Mock(pk=1, oidc_issuer='https://idp.example', oidc_subject='subject'),
        0.0,
    )

    assert response.status_code == 302
    assert 'renew=1' in response['Location']
    assert request.session.get('oidc_reauthentication') == [1, 'https://idp.example', 'subject']


def test_idle_human_session_is_logged_out() -> None:
    """An expired interactive session is ended before the view runs."""
    request = RequestFactory().get('/devices/')
    request.user = TrustpointUser(account_type=TrustpointUser.AccountType.HUMAN)
    request.session = SessionStore()
    request.session[IdleSessionTimeoutMiddleware.SESSION_KEY] = 0.0
    downstream = Mock()

    response = IdleSessionTimeoutMiddleware(downstream)(request)

    assert response.status_code == 302
    assert response['Location'].startswith('/users/login/')
    downstream.assert_not_called()


def test_stale_client_certificate_does_not_end_a_password_session() -> None:
    """A browser that also sends an old certificate keeps its password+OTP login."""
    request = RequestFactory().get('/devices/')
    request.META['HTTP_SSL_CLIENT_CERT'] = 'stale'
    request.user = Mock(is_authenticated=True)
    request.session = {BACKEND_SESSION_KEY: INTERACTIVE_BACKEND}
    downstream = Mock(return_value='downstream')

    response = ClientCertificateAuthenticationMiddleware(downstream)._authentication_failed(  # noqa: SLF001
        request,
        ValidationError('certificate rejected'),
    )

    assert response == 'downstream'
    assert request.user.is_authenticated


def test_public_paths_skip_client_certificate_authentication() -> None:
    """A public endpoint must not be turned into a certificate login."""
    request = RequestFactory().get('/static/app.css')
    request.user = Mock(is_authenticated=False)
    request.session = {}
    middleware = ClientCertificateAuthenticationMiddleware(Mock())

    assert middleware._skip_authentication(request, certificate_session=False) is True  # noqa: SLF001
