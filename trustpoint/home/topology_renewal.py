# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Explicit renewal of an existing local credential from the topology UI."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from cryptography import x509
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import permission_required
from django.core.exceptions import ValidationError
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext_lazy as _
from django.views.decorators.vary import vary_on_headers

from pki.forms.csr import CsrIssuanceForm
from pki.models import IssuedCredentialModel
from pki.services.credential_renewal import renew_issued_credential, renewal_mode
from users.models import TrustpointUser
from users.permissions import AppPermissions as Perm


class CredentialRenewalKeyForm(forms.Form):
    """Choose whether a generated-key credential keeps its existing private key."""

    key_mode = forms.ChoiceField(
        label=_('Private key'),
        choices=(
            ('new', _('Generate a new private key')),
            ('reuse', _('Reuse the existing private key')),
        ),
        initial='new',
        widget=forms.RadioSelect,
        help_text=_(
            'Reusing the key keeps the existing device key; generating a new key requires installing '
            'the replacement key and certificate.'
        ),
    )


def _renewal_form(mode: str, request: HttpRequest) -> forms.Form:
    """Bind the key-mode or CSR form for this renewal mode."""
    if mode == 'private_key':
        return CredentialRenewalKeyForm(request.POST if request.method == 'POST' else None)
    return CsrIssuanceForm(request.POST or None, request.FILES or None)


@permission_required(Perm.ISSUE_CERTIFICATES, raise_exception=True)
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def renew_credential(request: HttpRequest, device_id: int, pk: int) -> HttpResponse:
    """Explicitly renew one local credential, preserving its profile, subject and SAN."""
    credential = get_object_or_404(
        IssuedCredentialModel.objects.select_related(
            'credential__certificate',
            'certificate_profile',
            'device__domain__issuing_ca',
            'domain__issuing_ca',
        ),
        pk=pk,
        device_id=device_id,
    )
    mode = renewal_mode(credential.credential)
    if mode is None or credential.credential.certificate is None or credential.renewals.exists():
        raise Http404
    form = _renewal_form(mode, request)
    if request.method == 'POST' and form.is_valid():
        cleaned_data: dict[str, Any] = form.cleaned_data
        csr = cleaned_data.get('csr')
        try:
            replacement = renew_issued_credential(
                credential,
                actor=request.user if isinstance(request.user, TrustpointUser) else None,
                key_mode=cleaned_data.get('key_mode') if mode == 'private_key' else None,
                csr=csr if isinstance(csr, x509.CertificateSigningRequest) else None,
            )
        except (ValidationError, ValueError) as exc:
            form.add_error(None, exc if isinstance(exc, ValidationError) else str(exc))
        else:
            messages.success(
                request,
                _('Credential renewed as issuance #%(id)s. The previous credential remains active until revoked.')
                % {'id': replacement.pk},
            )
            query = urlencode({'issuance': replacement.pk})
            return redirect(f'{reverse("home:device", args=[credential.device_id])}?{query}#issuance-{replacement.pk}')
    return render(
        request,
        'home/topology/renew.html',
        {
            'device': credential.device,
            'credential': credential,
            'profile': credential.certificate_profile,
            'form': form,
            'renewal_mode': mode,
        },
    )
