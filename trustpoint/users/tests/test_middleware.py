# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the password-change gate on browser sessions."""

from __future__ import annotations

from unittest.mock import Mock

from django.contrib.auth import BACKEND_SESSION_KEY
from django.test import RequestFactory

from users.middleware import INTERACTIVE_BACKEND, PasswordChangeRequiredMiddleware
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
