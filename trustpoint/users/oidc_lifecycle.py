# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Receive access observations from a trusted identity lifecycle connector."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.http import Http404, HttpResponse, JsonResponse
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt

from management.models import OidcAuthenticationConfig
from users import oidc
from users.models import TrustpointUser
from users.oidc_sessions import reconcile_browser_sessions, record_lifecycle_observation

if TYPE_CHECKING:
    from django.contrib.auth.models import Group
    from django.db.models import QuerySet
    from django.http import HttpRequest
    from django.http.response import HttpResponseBase

MAX_BODY_BYTES = 16_384
MIN_TOKEN_BYTES = 32
MAX_SUBJECT_LENGTH = 255
SUBJECT_PAGE_SIZE = 200
MAX_OBSERVATION_AGE = timedelta(minutes=5)


@method_decorator(csrf_exempt, name='dispatch')
@method_decorator(never_cache, name='dispatch')
class OidcLifecycleView(View):
    """Expose active subjects and accept access observations for the enabled OIDC issuer."""

    http_method_names = ('get', 'post')
    config: OidcAuthenticationConfig

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        """Require HTTPS and the deployment's dedicated lifecycle token."""
        token_file = settings.TRUSTPOINT_OIDC_LIFECYCLE_TOKEN_FILE
        if not token_file:
            raise Http404
        try:
            token = Path(token_file).read_bytes().strip()
        except OSError:
            return HttpResponse(status=503)
        if len(token) < MIN_TOKEN_BYTES:
            return HttpResponse(status=503)
        authorization = request.headers.get('Authorization', '').encode()
        if not request.is_secure() or not secrets.compare_digest(authorization, b'Bearer ' + token):
            return HttpResponse(status=403)
        config = OidcAuthenticationConfig.enabled_configs().defer('client_secret').first()
        if config is None:
            raise Http404
        self.config = config
        return super().dispatch(request, *args, **kwargs)

    def get(self, request: HttpRequest) -> JsonResponse:
        """List one page of linked active subjects in cursor order."""
        cursor = request.GET.get('after', '')
        if len(cursor) > MAX_SUBJECT_LENGTH or '\x00' in cursor:
            return JsonResponse({'error': 'Invalid subject cursor.'}, status=400)
        subjects = self._accounts().filter(oidc_subject__gt=cursor).order_by('oidc_subject')
        page = list(subjects.values_list('oidc_subject', flat=True).distinct()[: SUBJECT_PAGE_SIZE + 1])
        body = {'issuer': self.config.issuer, 'subjects': page[:SUBJECT_PAGE_SIZE]}
        if len(page) > SUBJECT_PAGE_SIZE:
            return JsonResponse(body | {'next_after': page[SUBJECT_PAGE_SIZE - 1]})
        return JsonResponse(body)

    def post(self, request: HttpRequest) -> HttpResponse:
        """Apply an observation without granting new access; disablement deactivates the account."""
        if request.content_type != 'application/json':
            return HttpResponse(status=415)
        body = request.read(MAX_BODY_BYTES + 1)
        if len(body) > MAX_BODY_BYTES:
            return HttpResponse(status=413)
        try:
            data = json.loads(body)
            subject, active, groups, observed_at = _parse_observation(data, self.config.issuer)
        except (ValueError, UnicodeError):
            return HttpResponse(status=400)
        user = self._accounts().filter(oidc_subject=subject).first()
        if user is not None:
            if active and groups is None:
                record_lifecycle_observation(self.config, user, observed_at)
            else:
                eligible, role = _mapped_access(self.config, groups, active=active)
                reconcile_browser_sessions(
                    self.config,
                    user,
                    observed_at,
                    active=active,
                    eligible=eligible,
                    mapped_role=role,
                )
        return HttpResponse(status=204)

    def _accounts(self) -> QuerySet[TrustpointUser]:
        return TrustpointUser.objects.filter(
            oidc_issuer=self.config.issuer,
            is_active=True,
            account_type=TrustpointUser.AccountType.HUMAN,
        ).exclude(oidc_subject='')


def _parse_observation(data: object, issuer: str) -> tuple[str, bool, list[str] | None, datetime]:
    if not isinstance(data, dict) or data.get('issuer') != issuer:
        msg = 'Observation issuer does not match the enabled OIDC provider.'
        raise ValueError(msg)
    subject, active, groups, timestamp = (data.get(key) for key in ('sub', 'active', 'groups', 'observed_at'))
    if (
        not isinstance(subject, str)
        or not subject
        or '\x00' in subject
        or len(subject) > MAX_SUBJECT_LENGTH
        or not isinstance(active, bool)
    ):
        msg = 'Invalid lifecycle subject or active flag.'
        raise ValueError(msg)
    if groups is not None and (
        not isinstance(groups, list) or not all(isinstance(group, str) and group for group in groups)
    ):
        msg = 'Invalid lifecycle groups.'
        raise ValueError(msg)
    observed_at = parse_datetime(timestamp) if isinstance(timestamp, str) else None
    now = timezone.now()
    if observed_at is None or timezone.is_naive(observed_at) or not now - MAX_OBSERVATION_AGE <= observed_at <= now:
        msg = 'Invalid lifecycle observation timestamp.'
        raise ValueError(msg)
    return subject, active, groups, observed_at


def _mapped_access(
    config: OidcAuthenticationConfig,
    groups: list[str] | None,
    *,
    active: bool,
) -> tuple[bool, Group | None]:
    if not active:
        return False, None
    try:
        role = oidc.role_from_claims(config, {config.groups_claim or 'groups': groups})
    except oidc.OidcError:
        return False, None
    return True, role
