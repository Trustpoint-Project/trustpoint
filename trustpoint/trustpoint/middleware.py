# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""This module contains custom middleware."""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.views import redirect_to_login
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.deprecation import MiddlewareMixin

from setup_wizard.models import SetupWizardCompletedModel, SetupWizardConfigModel
from trustpoint.logger import LoggerMixin
from workflows2.services.dispatch import WorkflowDispatchService

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.http import HttpRequest, HttpResponse, HttpResponseBase


logger = logging.getLogger(__name__)


class TrustpointLoginRequiredMiddleware(LoggerMixin):
    """Redirect all unauthenticated requests to login, except for public paths."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware.

        Args:
            get_response: The next middleware/view callable in the Django chain.
        """
        self.get_response = get_response
        self.login_path = reverse('users:login')

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        """Handle an incoming request and apply redirects to login, if required.

        Args:
            request: The Django HTTP request.

        Returns:
            A redirect response when access is not allowed, otherwise the normal
            downstream response.
        """
        authenticated = request.user.is_authenticated
        path = request.path_info

        public = any(path.startswith(p) for p in settings.PUBLIC_PATHS)

        if not authenticated and public:
            return self.get_response(request)

        if not authenticated and not request.path_info.startswith(self.login_path):
            return redirect_to_login(request.get_full_path(), self.login_path)

        return self.get_response(request)


class SetupWizardRedirectMiddleware(LoggerMixin):
    """Redirect requests based on whether the global setup wizard has completed."""

    USERS_LOGIN_REVERSE = '/users/login/'

    SETUP_WIZARD_PATH = '/setup-wizard'
    SETUP_WIZARD_INDEX_REVERSE = '/setup-wizard/'

    WIZARD_COMPLETED_HOME_REVERSE = '/home/'

    ALLOWED_NO_USER_CREATED = (
        '/setup-wizard',
        '/setup-wizard/',
        '/setup-wizard/restore-backup',
        '/setup-wizard/restore-backup/',
        '/users/login',
        '/users/login/',
        '/setup-wizard/restore',
        '/setup-wizard/restore/',
    )

    ALLOWED_NON_AUTH_PATHS = (
        '/users/login',
        '/users/login/',
    )
    ALLOWED_NON_AUTH_WIZARD_NOT_COMPLETED_REDIRECT_PATH = '/users/login/'

    ALLOWED_AUTH_WIZARD_NOT_COMPLETED_PATHS = (
        '/setup-wizard',
        '/users/logout',
    )

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware.

        Args:
            get_response: The next middleware/view callable in the Django chain.
        """
        self.get_response = get_response

    @classmethod
    def _get_fresh_install_step_paths(cls) -> tuple[tuple[str, str, bool], ...]:
        """Return fresh-install step path metadata in wizard order."""
        config_model = SetupWizardConfigModel.get_singleton()
        return (
            (
                '/setup-wizard/fresh-install/admin-user/',
                '/setup-wizard/fresh-install/admin-user/',
                config_model.fresh_install_admin_user_submitted,
            ),
            (
                '/setup-wizard/fresh-install/database/',
                '/setup-wizard/fresh-install/database/',
                config_model.fresh_install_database_submitted,
            ),
            (
                '/setup-wizard/fresh-install/crypto-storage/',
                '/setup-wizard/fresh-install/crypto-storage/',
                config_model.fresh_install_crypto_storage_submitted,
            ),
            (
                '/setup-wizard/fresh-install/backend-config/',
                '/setup-wizard/fresh-install/backend-config/',
                config_model.fresh_install_backend_config_submitted,
            ),
            (
                '/setup-wizard/fresh-install/demo-data/',
                '/setup-wizard/fresh-install/demo-data/',
                config_model.fresh_install_demo_data_submitted,
            ),
            (
                '/setup-wizard/fresh-install/tls-config/',
                '/setup-wizard/fresh-install/tls-config/',
                config_model.fresh_install_tls_config_submitted,
            ),
            (
                '/setup-wizard/fresh-install/summary/',
                '/setup-wizard/fresh-install/summary/',
                config_model.fresh_install_summary_submitted,
            ),
        )

    @classmethod
    def _get_first_unsubmitted_redirect_path(cls) -> str:
        """Return the first fresh-install step that has not yet been submitted."""
        step_paths = cls._get_fresh_install_step_paths()
        first_unsubmitted = next(
            (redirect_path for _path_prefix, redirect_path, submitted in step_paths if not submitted),
            None,
        )
        if first_unsubmitted is not None:
            return first_unsubmitted
        return step_paths[-1][1]

    @classmethod
    def _get_fresh_install_redirect_path(cls, path: str) -> str | None:
        """Return the required fresh-install step redirect for a blocked path."""
        if not path.startswith('/setup-wizard/fresh-install'):
            return None

        if path in {'/setup-wizard/fresh-install/cancel', '/setup-wizard/fresh-install/cancel/'}:
            return None

        step_paths = cls._get_fresh_install_step_paths()
        first_unsubmitted_index = next(
            (index for index, (_path_prefix, _redirect_path, submitted) in enumerate(step_paths) if not submitted),
            len(step_paths) - 1,
        )

        requested_step_index = next(
            (
                index
                for index, (path_prefix, _redirect_path, _submitted) in enumerate(step_paths)
                if path.startswith(path_prefix)
            ),
            None,
        )
        if requested_step_index is None:
            return step_paths[first_unsubmitted_index][1]

        if requested_step_index <= first_unsubmitted_index:
            return None

        return step_paths[first_unsubmitted_index][1]

    @classmethod
    def _is_non_bootstrap_dev_environment(cls) -> bool:
        """Return whether the app runs in local development mode without bootstrap."""
        return not settings.DOCKER_CONTAINER and not getattr(settings, 'TRUSTPOINT_IS_BOOTSTRAP', False)

    @classmethod
    def _get_dev_environment_redirect_path(cls, path: str) -> str | None:
        """Return the redirect path for local development mode, if required."""
        if path.startswith(cls.SETUP_WIZARD_PATH):
            return cls.USERS_LOGIN_REVERSE
        return None

    @classmethod
    def _get_completed_wizard_redirect_path(cls, path: str) -> str | None:
        """Return the redirect path when the setup wizard is completed."""
        if path.startswith(cls.SETUP_WIZARD_INDEX_REVERSE):
            if getattr(settings, 'TRUSTPOINT_IS_BOOTSTRAP', False):
                return cls.USERS_LOGIN_REVERSE
            return cls.WIZARD_COMPLETED_HOME_REVERSE
        return None

    def _get_no_user_redirect_path(self, path: str) -> str | None:
        """Return the redirect path when no user exists yet, if required."""
        if path in self.ALLOWED_NO_USER_CREATED:
            return None

        self.logger.debug('redirecting to wizard index')
        return self.SETUP_WIZARD_INDEX_REVERSE

    def _get_unauthenticated_redirect_path(self, path: str) -> str | None:
        """Return the redirect path for unauthenticated users, if required."""
        if path in self.ALLOWED_NON_AUTH_PATHS:
            return None
        return self.USERS_LOGIN_REVERSE

    def _get_authenticated_redirect_path(self, path: str) -> str | None:
        """Return the redirect path for authenticated users while setup is incomplete."""
        if not path.startswith(self.ALLOWED_AUTH_WIZARD_NOT_COMPLETED_PATHS):
            config_model = SetupWizardConfigModel.get_singleton()
            if config_model.bootstrap_active_flow in {
                SetupWizardConfigModel.BootstrapFlow.CONNECT_EXISTING,
                SetupWizardConfigModel.BootstrapFlow.RESTORE_BACKUP,
            }:
                return self.SETUP_WIZARD_INDEX_REVERSE
            return self._get_first_unsubmitted_redirect_path()

        return self._get_fresh_install_redirect_path(path)

    def _get_incomplete_wizard_redirect_path(
        self,
        path: str,
        *,
        authenticated: bool,
        users_exists: bool,
    ) -> str | None:
        """Return the redirect path while the setup wizard is incomplete."""
        if not users_exists:
            return self._get_no_user_redirect_path(path)

        if not authenticated:
            return self._get_unauthenticated_redirect_path(path)

        return self._get_authenticated_redirect_path(path)

    def _get_redirect_path(self, request: HttpRequest) -> str | None:
        """Return the redirect path for the request, if required."""
        path = request.path_info

        if getattr(settings, 'TRUSTPOINT_IS_OPERATIONAL', False):
            return None

        # handle dev environment
        if self._is_non_bootstrap_dev_environment():
            return self._get_dev_environment_redirect_path(path)

        setup_wizard_completed = SetupWizardCompletedModel.setup_wizard_completed()
        self.logger.debug('setup_wizard_completed: %s', setup_wizard_completed)

        # handle wizard completed cases
        if setup_wizard_completed:
            return self._get_completed_wizard_redirect_path(path)

        users_exists = get_user_model().objects.exists()
        self.logger.debug('user_exists: %s', users_exists)

        authenticated = request.user.is_authenticated
        self.logger.debug('authenticated: %s', authenticated)

        return self._get_incomplete_wizard_redirect_path(
            path,
            authenticated=authenticated,
            users_exists=users_exists,
        )

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        """Handle an incoming request and apply redirects.

        Depends on wizard status, request path and if the user is authenticated.

        Args:
            request: The Django HTTP request.

        Returns:
            A redirect response when access is not allowed, otherwise the normal
            downstream response.
        """
        self.logger.debug('\n\npath_info: %s', request.path_info)

        redirect_dest = self._get_redirect_path(request)
        if redirect_dest is not None:
            self.logger.debug('redirecting dest: %s', redirect_dest)
            return redirect(redirect_dest, permanent=False)

        self.logger.debug('NOT redirecting')
        return self.get_response(request)


class Workflow2InlineDrainMiddleware(MiddlewareMixin):
    """Let the web process drain a stuck workflow backlog when inline execution is active."""

    DRAIN_INTERVAL_SECONDS = 5
    # Only jobs that stayed queued are a backlog; fresh work belongs to the worker
    # or to the request that emitted it, never to an unrelated page load.
    MIN_BACKLOG_AGE_SECONDS = 60
    # Keep a page request responsive; the worker (or the next request) handles the rest.
    MAX_TICKS_PER_REQUEST = 1
    MAX_JOBS_PER_REQUEST = 1

    def process_request(self, request: HttpRequest) -> None:
        """Emit the process start event, then drain backlog opportunistically."""
        from workflows2.integrations.management import emit_system_started_once  # noqa: PLC0415

        emit_system_started_once(process='web')
        if not request.user.is_authenticated:
            return
        now = time.monotonic()
        if now - getattr(self, '_last_drain_attempt', 0.0) < self.DRAIN_INTERVAL_SECONDS:
            return
        self._last_drain_attempt = now
        try:
            WorkflowDispatchService().drain_pending_jobs_if_inline(
                max_ticks=self.MAX_TICKS_PER_REQUEST,
                max_jobs=self.MAX_JOBS_PER_REQUEST,
                raise_on_limit=False,
                min_age_seconds=self.MIN_BACKLOG_AGE_SECONDS,
            )
        except Exception:
            logger.exception('Failed to drain queued Workflow jobs inline.')
