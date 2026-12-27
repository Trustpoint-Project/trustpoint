# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Public, read-only Margo discovery and SPIFFE trust bundles."""

from __future__ import annotations

import hashlib
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from django.conf import settings
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.cache import get_conditional_response
from django.views.decorators.http import require_safe

from pki.models.domain import DomainModel
from pki.services.trust_bundle import publish_bundle
from util.client_address import client_address
from util.rate_limit import increment_counter_below

if TYPE_CHECKING:
    from django.http import HttpRequest


def _published_domain(request: HttpRequest, slug: str, *, spiffe: bool = False) -> DomainModel:
    if not request.is_secure() or (not spiffe and slug not in settings.TRUSTPOINT_MARGO_DOMAINS):
        raise Http404
    expected_host = urlsplit(settings.TRUSTPOINT_PUBLIC_ORIGIN).netloc.lower().removesuffix(':443')
    if request.get_host().lower().removesuffix(':443') != expected_host:
        raise Http404
    domains = DomainModel.objects.select_related('issuing_ca__credential')
    if spiffe:
        domains = domains.filter(spiffe_bundle_enabled=True)
    return get_object_or_404(
        domains,
        unique_name=slug,
        is_active=True,
    )


def _rate_limited(request: HttpRequest, endpoint: str) -> HttpResponse | None:
    """Apply the shared per-client fixed-window budget to a trust endpoint."""
    limit = int(getattr(settings, 'TRUSTPOINT_MARGO_RATE_PER_MINUTE', 60))
    minute = int(time.time()) // 60
    key = f'margo-rate:{endpoint}:{client_address(request)}:{minute}'
    if increment_counter_below(key, limit):
        return None
    response = HttpResponse(status=429)
    response.headers['Retry-After'] = '60'
    response.headers['Cache-Control'] = 'no-store'
    return response


def _json_response(request: HttpRequest, payload: dict[str, object]) -> HttpResponse:
    response = JsonResponse(payload)
    etag = f'"{hashlib.sha256(response.content).hexdigest()}"'
    response.headers['ETag'] = etag
    response.headers['Cache-Control'] = 'no-cache'
    return get_conditional_response(request, etag=etag, response=response) or response


@require_safe
def discovery(request: HttpRequest, slug: str | None = None) -> HttpResponse:
    """Return one trust domain and its canonical bundle URL."""
    limited = _rate_limited(request, 'discovery')
    if limited is not None:
        return limited
    slug = slug if slug is not None else settings.TRUSTPOINT_MARGO_DEFAULT_DOMAIN
    domain = _published_domain(request, slug)
    bundle_path = reverse('margo-bundle', kwargs={'slug': slug})
    return _json_response(
        request,
        {
            'trustDomain': domain.unique_name,
            'trustBundleUri': f'{settings.TRUSTPOINT_PUBLIC_ORIGIN}{bundle_path}',
        },
    )


@require_safe
def bundle(request: HttpRequest, slug: str, *, spiffe: bool = False) -> HttpResponse:
    """Return the public trust anchors from the domain's CA chains."""
    limited = _rate_limited(request, 'bundle')
    if limited is not None:
        return limited
    domain = _published_domain(request, slug, spiffe=spiffe)
    try:
        payload = publish_bundle(domain)
    except ValueError as exc:
        raise Http404 from exc
    return _json_response(request, payload)
