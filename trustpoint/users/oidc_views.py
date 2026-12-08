# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""OpenID Connect login views for the web interface."""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login
from django.core.exceptions import ValidationError
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import redirect, resolve_url
from django.urls import reverse
from django.utils.crypto import constant_time_compare
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views import View
from django.views.decorators.cache import never_cache

from management.models import OidcAuthenticationConfig
from users import oidc
from users.authentication import OIDC_CONFIGURATION_SESSION_KEY, OIDC_ROLE_SESSION_KEY

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponse

OIDC_SESSION_KEY = 'oidc_login_requests'
PENDING_LOGIN_LIMIT = 3


@method_decorator(never_cache, name='dispatch')
class OidcLoginView(View):
    """Start the authorization-code flow at the configured identity provider."""

    http_method_names = ('get',)

    def get(self, request: HttpRequest) -> HttpResponse:
        """Redirect the browser to the provider with a fresh state, nonce, and PKCE verifier."""
        config = OidcAuthenticationConfig.enabled_configs().defer('client_secret').first()
        if config is None:
            raise Http404
        try:
            metadata = oidc.discover(config.issuer)
        except oidc.OidcError as exc:
            messages.error(request, str(exc))
            return redirect('users:login')

        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        next_url = request.GET.get('next', '')
        if not url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            next_url = ''
        redirect_uri = request.build_absolute_uri(reverse('users:oidc_callback'))
        pending = request.session.get(OIDC_SESSION_KEY)
        if not isinstance(pending, dict):
            pending = {}
        pending[state] = {
            'issuer': config.issuer,
            'client_id': config.client_id,
            'state': state,
            'nonce': nonce,
            'verifier': code_verifier,
            'redirect_uri': redirect_uri,
            'next': next_url,
        }
        # A second tab must not cancel an attempt already in flight.
        for stale_state in list(pending)[:-PENDING_LOGIN_LIMIT]:
            del pending[stale_state]
        request.session[OIDC_SESSION_KEY] = pending
        return HttpResponseRedirect(
            oidc.authorization_url(
                config,
                metadata,
                redirect_uri=redirect_uri,
                state=state,
                nonce=nonce,
                code_verifier=code_verifier,
            )
        )


@method_decorator(never_cache, name='dispatch')
class OidcCallbackView(View):
    """Validate the provider response and sign in the linked Trustpoint account."""

    http_method_names = ('get',)

    def get(self, request: HttpRequest) -> HttpResponse:  # noqa: PLR0911 - one early exit per invalid response
        """Complete the flow only for the session that started it."""
        state = request.GET.get('state', '')
        pending_requests = request.session.get(OIDC_SESSION_KEY)
        pending = pending_requests.get(state) if isinstance(pending_requests, dict) else None
        if not isinstance(pending, dict) or not all(
            isinstance(pending.get(key), str) for key in ('state', 'nonce', 'verifier', 'redirect_uri')
        ):
            return self._fail(request, _('The sign-in request has expired. Try again.'))
        if not constant_time_compare(state, str(pending['state'])):
            return self._fail(request, _('The sign-in response is invalid. Try again.'))
        self._consume(request, state)
        if request.GET.get('error'):
            return self._fail(request, _('Single sign-on was cancelled or rejected.'))
        code = request.GET.get('code', '')
        if not code:
            return self._fail(request, _('The identity provider did not return an authorization code.'))

        try:
            config = OidcAuthenticationConfig.enabled_configs().first()
        except ValidationError:
            return self._fail(request, _('The identity provider credentials could not be loaded.'))
        if config is None or (config.issuer, config.client_id) != (pending.get('issuer'), pending.get('client_id')):
            return self._fail(request, _('The single sign-on configuration changed. Try again.'))

        try:
            metadata = oidc.discover(config.issuer)
            id_token = oidc.fetch_id_token(
                config,
                metadata,
                code=code,
                redirect_uri=str(pending['redirect_uri']),
                code_verifier=str(pending['verifier']),
            )
            claims = oidc.validate_id_token(config, metadata, id_token, str(pending['nonce']))
            role = oidc.role_from_claims(config, claims)
        except oidc.OidcError as exc:
            return self._fail(request, str(exc))

        user = authenticate(request, oidc_issuer=config.issuer, oidc_subject=claims['sub'])
        if user is None:
            return self._fail(request, _('No active Trustpoint account is linked to this identity.'))
        login(request, user)
        request.session[OIDC_CONFIGURATION_SESSION_KEY] = oidc.session_configuration(config)
        request.session[OIDC_ROLE_SESSION_KEY] = role.pk if role is not None else None

        next_url = str(pending.get('next') or '')
        if not url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            next_url = resolve_url(settings.LOGIN_REDIRECT_URL)
        return redirect(next_url)

    @staticmethod
    def _consume(request: HttpRequest, state: str) -> None:
        """Drop the used attempt and keep other tabs' attempts in flight."""
        pending_requests = request.session.get(OIDC_SESSION_KEY)
        if not isinstance(pending_requests, dict):
            return
        pending_requests.pop(state, None)
        if pending_requests:
            request.session[OIDC_SESSION_KEY] = pending_requests
        else:
            del request.session[OIDC_SESSION_KEY]

    @staticmethod
    def _fail(request: HttpRequest, message: str) -> HttpResponse:
        """Show a safe error on the login page without revealing provider details."""
        messages.error(request, message)
        return redirect('users:login')
