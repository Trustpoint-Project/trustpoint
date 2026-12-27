# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""OpenID Connect login views for the web interface."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login
from django.contrib.sessions.backends.db import SessionStore
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import Http404, HttpResponse, HttpResponseRedirect, QueryDict
from django.shortcuts import redirect, resolve_url
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt

from management.models import OidcAuthenticationConfig
from users import audit, oidc
from users.authentication import (
    OIDC_BROWSER_SESSION_KEY,
    OIDC_CONFIGURATION_SESSION_KEY,
    OIDC_ERROR_SESSION_KEY,
    OIDC_REAUTHENTICATED_AT_KEY,
    OIDC_REAUTHENTICATION_KEY,
    OIDC_ROLE_SESSION_KEY,
)
from users.oidc_sessions import LOGIN_TIMEOUT_SECONDS, authorize_browser_session, revoke_provider_sessions
from util.client_address import client_address
from util.rate_limit import increment_counter_below

if TYPE_CHECKING:
    from django.http import HttpRequest

OIDC_SESSION_KEY = 'oidc_login_requests'
OIDC_FLOW_COOKIE_PREFIX = 'trustpoint_oidc_'
OIDC_STATE_LENGTH = 32
OIDC_LOGIN_RATE_PER_MINUTE = 60
MAX_LOGOUT_BODY_BYTES = 16_384


@method_decorator(never_cache, name='dispatch')
class OidcLoginView(View):
    """Start the authorization-code flow at the configured identity provider."""

    http_method_names = ('get',)

    def get(self, request: HttpRequest) -> HttpResponse:
        """Redirect the browser to the provider with a fresh state, nonce, and PKCE verifier."""
        expected_identity = None
        if request.GET.get('renew') == '1':
            expected_identity = request.session.get(OIDC_REAUTHENTICATION_KEY)
            if expected_identity is None:
                return redirect('users:login')
        config = OidcAuthenticationConfig.enabled_configs().defer('client_secret').first()
        if config is None:
            raise Http404
        minute = int(timezone.now().timestamp()) // 60
        if not increment_counter_below(
            f'oidc-login:{client_address(request)}:{minute}',
            OIDC_LOGIN_RATE_PER_MINUTE,
        ):
            return HttpResponse(_('Too many sign-in attempts. Try again later.'), status=429)
        Session.objects.filter(expire_date__lte=timezone.now()).delete()
        try:
            metadata = oidc.discover(config.issuer)
        except oidc.OidcError as exc:
            messages.error(request, str(exc))
            request.session[OIDC_ERROR_SESSION_KEY] = True
            return redirect('users:login')

        flow = SessionStore()
        flow.set_expiry(LOGIN_TIMEOUT_SECONDS)
        flow.create()
        state = str(flow.session_key)
        browser_proof = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        now = timezone.now().timestamp()
        next_url = request.GET.get('next', '')
        if not url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            next_url = ''
        redirect_uri = request.build_absolute_uri(reverse('users:oidc_callback'))
        flow[OIDC_SESSION_KEY] = {
            'issuer': config.issuer,
            'client_id': config.client_id,
            'state': state,
            'nonce': nonce,
            'verifier': code_verifier,
            'redirect_uri': redirect_uri,
            'next': next_url,
            'started_at': now,
            'expected_identity': expected_identity,
            'browser_proof': browser_proof,
        }
        flow.save()
        response = HttpResponseRedirect(
            oidc.authorization_url(
                config,
                metadata,
                redirect_uri=redirect_uri,
                state=state,
                nonce=nonce,
                code_verifier=code_verifier,
            )
        )

        callback_path = reverse('users:oidc_callback')
        response.set_cookie(
            f'{OIDC_FLOW_COOKIE_PREFIX}{state}',
            browser_proof,
            max_age=LOGIN_TIMEOUT_SECONDS,
            secure=request.is_secure(),
            httponly=True,
            samesite='Lax',
            path=callback_path,
        )
        return response


@method_decorator(never_cache, name='dispatch')
class OidcCallbackView(View):
    """Validate the provider response and sign in the linked Trustpoint account."""

    http_method_names = ('get',)

    def get(self, request: HttpRequest) -> HttpResponse:  # noqa: C901, PLR0911 - one early exit per invalid response
        """Complete the flow only for the session that started it."""
        state = request.GET.get('state', '')
        pending = self._consume(request, state)
        started = pending.get('started_at') if isinstance(pending, dict) else None
        if (
            not isinstance(pending, dict)
            or not all(isinstance(pending.get(key), str) for key in ('state', 'nonce', 'verifier', 'redirect_uri'))
            or not isinstance(started, (float, int))
            or not 0 <= timezone.now().timestamp() - started < LOGIN_TIMEOUT_SECONDS
        ):
            return self._fail(request, _('The sign-in request has expired. Try again.'))
        next_url = str(pending.get('next') or '')
        expected_identity = pending.get('expected_identity')
        try:
            config = OidcAuthenticationConfig.enabled_configs().first()
        except ValidationError:
            return self._fail(request, _('The identity provider credentials could not be loaded.'), next_url)
        if config is None or (config.issuer, config.client_id) != (pending.get('issuer'), pending.get('client_id')):
            return self._fail(request, _('The single sign-on configuration changed. Try again.'), next_url)

        claims = None

        def reject(reason: object) -> HttpResponse:
            """Audit only failures after a token proved an identity, then show a safe error."""
            if claims is not None:
                audit.record_sign_in_failed(config=config, claims=claims, reason=reason)
            return self._fail(request, str(reason), next_url)

        if request.GET.get('error'):
            return self._fail(request, _('Single sign-on was cancelled or rejected.'), next_url)
        if expected_identity is not None and (
            request.user.is_authenticated or expected_identity != request.session.get(OIDC_REAUTHENTICATION_KEY)
        ):
            return reject(_('Single sign-on was cancelled or rejected.'))
        code = request.GET.get('code', '')
        if not code:
            return self._fail(request, _('The identity provider did not return an authorization code.'), next_url)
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
            return reject(exc)

        try:
            user, session = authorize_browser_session(
                config,
                claims,
                datetime.fromtimestamp(started, tz=UTC),
                request,
                expected_identity=expected_identity,
                role=role,
            )
        except oidc.OidcError as exc:
            return self._fail(request, str(exc), next_url)

        login(request, user)
        request.session.pop(OIDC_REAUTHENTICATION_KEY, None)
        if expected_identity is not None:
            request.session[OIDC_REAUTHENTICATED_AT_KEY] = timezone.now().timestamp()
        else:
            request.session.pop(OIDC_REAUTHENTICATED_AT_KEY, None)
        request.session[OIDC_BROWSER_SESSION_KEY] = session.pk
        request.session[OIDC_CONFIGURATION_SESSION_KEY] = oidc.session_configuration(config)
        request.session[OIDC_ROLE_SESSION_KEY] = role.pk if role is not None else None

        if not url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            next_url = resolve_url(settings.LOGIN_REDIRECT_URL)
        return redirect(next_url)

    @staticmethod
    def _consume(request: HttpRequest, state: str) -> object:
        """Consume this browser's request once without changing other pending requests."""
        browser_proof = request.COOKIES.get(f'{OIDC_FLOW_COOKIE_PREFIX}{state}')
        if browser_proof and len(state) == OIDC_STATE_LENGTH and state.isascii() and state.isalnum():
            with transaction.atomic():
                flow = (
                    Session.objects.select_for_update()
                    .filter(
                        session_key=state,
                        expire_date__gt=timezone.now(),
                    )
                    .first()
                )
                if flow is not None:
                    pending = flow.get_decoded().get(OIDC_SESSION_KEY)
                    if isinstance(pending, dict) and constant_time_compare(
                        browser_proof,
                        str(pending.get('browser_proof', '')),
                    ):
                        flow.delete()
                        return pending
            return None

        # Accept requests issued under the previous session layout during upgrades.
        pending_requests = request.session.get(OIDC_SESSION_KEY)
        if not isinstance(pending_requests, dict) or state not in pending_requests:
            return None
        pending = pending_requests.pop(state)
        if pending_requests:
            request.session[OIDC_SESSION_KEY] = pending_requests
        else:
            del request.session[OIDC_SESSION_KEY]
        return pending

    @staticmethod
    def _fail(request: HttpRequest, message: str, next_url: str = '') -> HttpResponse:
        """Show a safe error on the login page without revealing provider details."""
        messages.error(request, message)
        request.session[OIDC_ERROR_SESSION_KEY] = True
        login_url = reverse('users:login')
        if next_url and url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            login_url = f'{login_url}?{urlencode({"next": next_url})}'
        return redirect(login_url)


@method_decorator(csrf_exempt, name='dispatch')
@method_decorator(never_cache, name='dispatch')
class OidcBackchannelLogoutView(View):
    """Accept signed logout notifications directly from the configured provider."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest) -> HttpResponse:
        """Validate the notification before selecting any sessions to revoke."""
        if request.content_type != 'application/x-www-form-urlencoded':
            return HttpResponse(status=400)
        body = request.read(MAX_LOGOUT_BODY_BYTES + 1)
        if len(body) > MAX_LOGOUT_BODY_BYTES:
            return HttpResponse(status=413)
        tokens = QueryDict(body, encoding='utf-8').getlist('logout_token')
        if len(tokens) != 1 or not tokens[0]:
            return HttpResponse(status=400)

        config = OidcAuthenticationConfig.enabled_configs().only('issuer', 'client_id').first()
        if config is None:
            raise Http404
        try:
            metadata = oidc.discover(config.issuer)
        except oidc.OidcError:
            return HttpResponse(status=503)
        try:
            claims = oidc.validate_logout_token(config, metadata, tokens[0])
        except oidc.OidcError as exc:
            return HttpResponse(status=503 if isinstance(exc, oidc.OidcSigningKeysUnavailableError) else 400)
        revoke_provider_sessions(config, claims)
        return HttpResponse(status=200)
