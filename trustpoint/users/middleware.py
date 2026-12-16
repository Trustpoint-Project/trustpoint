# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Middleware for web authentication and service account security and per-user preferences."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, REDIRECT_FIELD_NAME, login, logout
from django.contrib.auth.middleware import AuthenticationMiddleware
from django.contrib.auth.models import Group
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.shortcuts import redirect, resolve_url
from django.urls import reverse
from django.utils import timezone, translation
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django_otp import DEVICE_ID_SESSION_KEY

from management.i18n_context import reset_current_user, set_current_user
from management.models import AccountSecurityConfig, OidcAuthenticationConfig, PasswordPolicy

from . import oidc
from .authentication import (
    CERTIFICATE_BACKEND,
    CERTIFICATE_LOGIN_ERROR_SESSION_KEY,
    OIDC_BACKEND,
    OIDC_BROWSER_SESSION_KEY,
    OIDC_CONFIGURATION_SESSION_KEY,
    OIDC_REAUTHENTICATION_KEY,
    OIDC_ROLE_SESSION_KEY,
    REJECTED_CERTIFICATE_SESSION_KEY,
    ClientCertificateBackend,
)
from .management_backend import INTERACTIVE_BACKEND
from .models import BuiltinRole, OidcBrowserSession, TrustpointUser, UserOTPDevice

SESSION_ACTIVITY_WRITE_INTERVAL_SECONDS = 60
API_PATH_PREFIXES = ('/api/', '/mcp', '/.well-known/oauth-')


def _is_api_request(path: str) -> bool:
    """Return whether a request authenticates without the browser session."""
    return path.startswith(API_PATH_PREFIXES)


def _is_navigation_request(request: HttpRequest) -> bool:
    """Return whether a request is a top-level browser navigation.

    Fetch and XHR always send an ``Accept`` header, so an absent header counts as
    a navigation for the few clients that omit it.
    """
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return False
    accept = request.headers.get('Accept', '')
    return 'text/html' in accept if accept else True


if TYPE_CHECKING:
    from collections.abc import Callable

    from django.contrib.auth.models import AnonymousUser
    from django.http import HttpRequest, HttpResponse


class TrustpointAuthenticationMiddleware(AuthenticationMiddleware):
    """Resolve the Django session and apply any OIDC role to its request user."""

    async_capable = False

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Use Django's request user and session validation."""
        self.downstream = get_response
        super().__init__(self._authorize_request)

    def _authorize_request(self, request: HttpRequest) -> HttpResponse:
        """Check SSO authorization before reaching downstream middleware or views."""
        self._authorize_local_session(request)
        response = self._authorize_oidc_request(request)
        return response if response is not None else self.downstream(request)

    @staticmethod
    def _authorize_local_session(request: HttpRequest) -> None:
        """End password or certificate sessions that the administrator SSO policy now refuses."""
        if (
            settings.TRUSTPOINT_IS_BOOTSTRAP
            or _is_api_request(request.path_info)
            or request.session.get(BACKEND_SESSION_KEY) not in (INTERACTIVE_BACKEND, CERTIFICATE_BACKEND)
        ):
            return
        user = request.user
        if isinstance(user, TrustpointUser) and user.is_authenticated and not oidc.local_login_allowed(user):
            logout(request)

    def _authorize_oidc_request(self, request: HttpRequest) -> HttpResponse | None:  # noqa: PLR0911 - fail closed
        """Apply the mapped role only while the linked account and grant are active."""
        if request.session.get(BACKEND_SESSION_KEY) != OIDC_BACKEND:
            return None
        user = request.user
        session_id = request.session.get(OIDC_BROWSER_SESSION_KEY)
        config = (
            OidcAuthenticationConfig.enabled_configs()
            .only('issuer', 'client_id', 'groups_claim', 'role_mapping')
            .first()
        )
        if (
            config is None
            or not isinstance(user, TrustpointUser)
            or not isinstance(session_id, int)
            or user.oidc_issuer != config.issuer
            or not oidc.is_role_mapping(config.role_mapping)
            or request.session.get(OIDC_CONFIGURATION_SESSION_KEY) != oidc.session_configuration(config)
        ):
            logout(request)
            return None
        session = (
            OidcBrowserSession.objects.filter(pk=session_id, user=user, subject=oidc.claim_digest(user.oidc_subject))
            .only('expires_at')
            .first()
        )
        if session is None:
            logout(request)
            return None
        now = timezone.now()
        if session.expires_at <= now:
            return self._reauthorize(request, user, now.timestamp())
        role_id = request.session.get(OIDC_ROLE_SESSION_KEY)
        if role_id is None:
            if config.role_mapping:
                logout(request)
            return None
        role = Group.objects.exclude(name=BuiltinRole.SERVICE).select_related('profile').filter(pk=role_id).first()
        if role is None or role.name not in config.role_mapping.values():
            logout(request)
            return None
        user.apply_oidc_role(role)

        async def session_user() -> TrustpointUser:
            return user

        request.auser = session_user
        return None

    @staticmethod
    def _reauthorize(request: HttpRequest, user: TrustpointUser, now: float) -> HttpResponse | None:
        """Require a new provider decision without replaying a request with side effects."""
        login_path = reverse('users:login')
        path = request.path_info
        if _is_api_request(path) or path.startswith(login_path) or path == reverse('users:logout'):
            logout(request)
            return None
        if not _is_navigation_request(request):
            # A background poll must not end the session; the next page load renews it.
            return JsonResponse({'error': 'reauthentication required'}, status=401)
        renew = request.method == 'GET' and not IdleSessionTimeoutMiddleware.is_expired(request, now)
        logout(request)
        if request.method != 'GET':
            return redirect(f'{login_path}?oidc_retry=1')
        if renew:
            request.session[OIDC_REAUTHENTICATION_KEY] = [user.pk, user.oidc_issuer, user.oidc_subject]
            return redirect_to_login(request.get_full_path(), f'{reverse("users:oidc_login")}?renew=1')
        return redirect_to_login(request.get_full_path(), login_path)


class ClientCertificateAuthenticationMiddleware:
    """Sign in users with registered TLS certificates and recheck certificate sessions."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Store the next middleware and the certificate validation backend."""
        self.get_response = get_response
        self.backend = ClientCertificateBackend()
        self.login_path = reverse('users:login')
        self.logout_path = reverse('users:logout')

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Authenticate web requests without interfering with password login or public APIs."""
        certificate_session = request.session.get(BACKEND_SESSION_KEY) == CERTIFICATE_BACKEND
        if self._skip_authentication(request, certificate_session=certificate_session):
            return self.get_response(request)
        if not request.META.get('HTTP_SSL_CLIENT_CERT') and not certificate_session:
            return self.get_response(request)

        try:
            user = self._authenticate(request)
        except ValidationError as exc:
            return self._authentication_failed(request, exc)

        if not request.user.is_authenticated or request.user.pk != user.pk or not certificate_session:
            # Django flushes a different user's session and replaces request.user, including its permissions.
            login(request, user, backend=CERTIFICATE_BACKEND)
        request.session.pop(CERTIFICATE_LOGIN_ERROR_SESSION_KEY, None)
        request.session.pop(REJECTED_CERTIFICATE_SESSION_KEY, None)
        if request.path_info == self.login_path:
            next_url = request.GET.get(REDIRECT_FIELD_NAME, '')
            if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}, require_https=True):
                next_url = resolve_url(settings.LOGIN_REDIRECT_URL)
            return redirect(next_url)
        return self.get_response(request)

    def _authenticate(self, request: HttpRequest) -> TrustpointUser:
        """Select the authenticated user exclusively from the validated certificate."""
        user = self.backend.authenticate(request, certificate_login=True)
        if user is None:
            raise ValidationError(_('No valid client certificate was supplied.'))
        return user

    def _authentication_failed(self, request: HttpRequest, error: ValidationError) -> HttpResponse:
        """Ignore a bad client certificate for password sessions; log out certificate sessions."""
        # A stale certificate in the browser must not end a password + OTP session.
        if request.user.is_authenticated and request.session.get(BACKEND_SESSION_KEY) == INTERACTIVE_BACKEND:
            return self.get_response(request)
        certificate_digest = hashlib.sha256(request.META.get('HTTP_SSL_CLIENT_CERT', '').encode('utf-8')).hexdigest()
        logout(request)
        request.session[REJECTED_CERTIFICATE_SESSION_KEY] = certificate_digest
        request.session[CERTIFICATE_LOGIN_ERROR_SESSION_KEY] = ' '.join(error.messages)
        next_path = request.get_full_path() if request.path_info != self.login_path else ''
        return redirect_to_login(next_path, f'{self.login_path}?password=1')

    def _skip_authentication(self, request: HttpRequest, *, certificate_session: bool) -> bool:
        """Leave password/OTP fallback, logout, bootstrap, and unauthenticated public requests usable."""
        path = request.path_info
        if settings.TRUSTPOINT_IS_BOOTSTRAP:
            return True
        if request.user.is_authenticated and request.session.get(BACKEND_SESSION_KEY) == OIDC_BACKEND:
            return True
        if (
            not certificate_session
            and not request.user.is_authenticated
            and any(path.startswith(prefix) for prefix in settings.PUBLIC_PATHS)
        ):
            return True
        if path.startswith('/static/') or path == self.logout_path:
            return True
        if path.startswith(self.login_path) and (
            path != self.login_path or request.method != 'GET' or request.GET.get('password') == '1'
        ):
            return True
        # Login rotates CSRF tokens; authenticate new sessions on navigation, before forms are submitted.
        return not request.user.is_authenticated and request.method not in {'GET', 'HEAD'}


class PasswordOTPRequiredMiddleware:
    """Enforce OTP on web sessions authenticated by the password backend."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Store the next middleware or view."""
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Require a fresh password and OTP for existing unverified password sessions."""
        if (
            not _is_api_request(request.path_info)
            and request.user.is_authenticated
            and request.session.get(BACKEND_SESSION_KEY) == INTERACTIVE_BACKEND
            and PasswordPolicy.is_otp_required()
        ):
            device = UserOTPDevice.objects.filter(user=request.user, confirmed=True).only('id').first()
            if device is None or request.session.get(DEVICE_ID_SESSION_KEY) != device.persistent_id:
                logout(request)
                next_path = '' if request.path_info.startswith('/users/') else request.get_full_path()
                return redirect_to_login(next_path, reverse('users:login'))
        return self.get_response(request)


class UserPreferencesMiddleware:
    """Apply the authenticated user's language, timezone, and theme for the request."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware."""
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Activate the current user's settings for this request."""
        user = request.user
        user_token = set_current_user(user if user.is_authenticated else None)
        if user.is_authenticated:
            language = getattr(user, 'language', None) or settings.LANGUAGE_CODE
            tz_name = getattr(user, 'timezone', None) or settings.TIME_ZONE
            translation.activate(language)
            timezone.activate(tz_name)
            request.__dict__['LANGUAGE_CODE'] = language
            request.__dict__['timezone_name'] = tz_name

        try:
            return self.get_response(request)
        finally:
            reset_current_user(user_token)
            if user.is_authenticated:
                translation.deactivate()
                timezone.deactivate()


class PasswordChangeRequiredMiddleware:
    """Force users marked for password rotation through the change-password page."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware."""
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Redirect flagged authenticated users until they change their password."""
        if (
            not _is_api_request(request.path_info)
            and request.user.is_authenticated
            and request.session.get(BACKEND_SESSION_KEY) != OIDC_BACKEND
            and request.user.has_usable_password()
            and (
                getattr(request.user, 'must_change_password', False)
                or (
                    getattr(request.user, 'account_type', None) == TrustpointUser.AccountType.HUMAN
                    and request.user.password_is_expired()
                )
            )
            and request.path != reverse('users:password-change-required')
            and request.path != reverse('users:logout')
            and not request.path.startswith('/static/')
        ):
            return redirect(reverse('users:password-change-required'))
        return self.get_response(request)


class IdleSessionTimeoutMiddleware:
    """Expire inactive interactive human-user sessions using runtime policy."""

    SESSION_KEY = '_trustpoint_last_activity'

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware."""
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Enforce inactivity timeout without affecting API authentication."""
        user = request.user
        if not self._is_interactive_human_request(request, user):
            return self.get_response(request)

        now = timezone.now().timestamp()
        last_activity = request.session.get(self.SESSION_KEY)
        if self.is_expired(request, now):
            logout(request)
            return redirect(f'{reverse("users:login")}?next={request.path}')

        # Avoid rewriting the session on every request while still recording
        # activity often enough for the configured timeout to be accurate.
        if last_activity is None or now - float(last_activity) >= SESSION_ACTIVITY_WRITE_INTERVAL_SECONDS:
            request.session[self.SESSION_KEY] = now
        return self.get_response(request)

    @classmethod
    def is_expired(cls, request: HttpRequest, now: float) -> bool:
        """Apply the same idle limit before silently renewing an OIDC session."""
        last_activity = request.session.get(cls.SESSION_KEY)
        return last_activity is not None and now - float(last_activity) >= (
            AccountSecurityConfig.get().idle_timeout_minutes * 60
        )

    @staticmethod
    def _is_interactive_human_request(
        request: HttpRequest,
        user: TrustpointUser | AnonymousUser,
    ) -> bool:
        """Return whether the request belongs to a human browser session."""
        return bool(
            isinstance(user, TrustpointUser)
            and user.is_authenticated
            and user.account_type == TrustpointUser.AccountType.HUMAN
            and not _is_api_request(request.path)
            and request.path not in {reverse('users:login'), reverse('users:logout')}
        )


class ServiceAccountMiddleware:
    """Middleware to prevent service accounts from logging into the Web UI.

    Service accounts should only use API authentication, not interactive Web UI login.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware.

        Args:
            get_response: The next middleware or view.
        """
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Process the request.

        Args:
            request: The HTTP request.

        Returns:
            The HTTP response.
        """
        if (
            request.user.is_authenticated
            and hasattr(request.user, 'account_type')
            and request.user.account_type == TrustpointUser.AccountType.SERVICE
        ):
            if self._is_api_path(request.path):
                return self.get_response(request)

            logout(request)
            return redirect(f'{reverse("users:login")}?error=service_account')

        return self.get_response(request)

    @staticmethod
    def _is_api_path(path: str) -> bool:
        """Check if the path is an API endpoint.

        Args:
            path: The request path.

        Returns:
            True if it's an API path.
        """
        return _is_api_request(path)
