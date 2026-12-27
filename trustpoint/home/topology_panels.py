# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Small configuration surfaces reusing PKI validation, audit and save behavior."""

from __future__ import annotations

from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from django.contrib.messages import get_messages
from django.http import HttpResponse, JsonResponse

from pki.forms import IssuingCaCrlCycleForm
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.views.domains import DomainConfigView
from pki.views.issuing_cas import IssuingCaConfigView

from .topology_health import REMOTE_RA_TYPES

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.http import HttpRequest

    from pki.models import CaModel


class AuthorityPanel(IssuingCaConfigView):
    """Offer cycle editing only where Trustpoint can generate local CRLs."""

    template_name = 'home/topology/ca_form.html'

    def get_queryset(self) -> QuerySet[CaModel]:
        """Keep the original exclusions and reject inactive or remote authorities."""
        return super().get_queryset().filter(is_active=True).exclude(ca_type__in=REMOTE_RA_TYPES)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Render only the CRL cycle form instead of the full CA configuration context."""
        del kwargs
        return {
            'object': self.object,
            'issuing_ca': self.object,
            'crl_cycle_form': IssuingCaCrlCycleForm(instance=self.object),
        }

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Return the bound error form or acknowledge the existing handler's save."""
        result = super().post(request, *args, **kwargs)
        if result.status_code == HTTPStatus.FOUND:
            return HttpResponse(status=HTTPStatus.NO_CONTENT)
        result.status_code = HTTPStatus.UNPROCESSABLE_ENTITY
        return result


class DomainPanel(DomainConfigView):
    """Edit the complete domain profile selection using the existing config handler."""

    template_name = 'home/topology/domain_form.html'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Use the same alias limit as the model and full configuration handler."""
        return super().get_context_data(alias_limit=DomainAllowedCertificateProfileModel.MAX_ALIAS_LENGTH, **kwargs)

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Leave entered fields in the browser on a rejected domain update."""
        result = super().post(request, *args, **kwargs)
        if result.headers.get('Location') == str(self.success_url):
            return HttpResponse(status=HTTPStatus.NO_CONTENT)
        return JsonResponse(
            {'errors': [str(message) for message in get_messages(request)]}, status=HTTPStatus.UNPROCESSABLE_ENTITY
        )
