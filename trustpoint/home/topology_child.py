# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Import an issuing CA under a specific recorded parent."""

from __future__ import annotations

from http import HTTPStatus
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from django.db import transaction
from django.http import Http404, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.translation import gettext as _

from management.models import SecurityConfig
from onboarding.models import NoOnboardingPkiProtocol
from pki.forms.issuing_cas import IssuingCaAddFileImportPkcs12Form
from pki.models import CaModel
from pki.views.issuing_cas import IssuingCaFileImportView

from .topology_creation import _errors

if TYPE_CHECKING:
    from cryptography import x509
    from django.http import HttpResponse
    from trustpoint_core.serializer import CredentialSerializer

    from pki.forms.issuing_cas import IssuingCaAddFileImportSeparateFilesForm


def accepts_child(parent: CaModel) -> bool:
    """Exclude inactive, management, legacy and remote registration authorities."""
    try:
        policy = SecurityConfig.get_single()
    except (SecurityConfig.DoesNotExist, SecurityConfig.MultipleObjectsReturned):
        return False
    return (
        policy.allow_imported_private_keys
        and NoOnboardingPkiProtocol.MANUAL.value in (policy.permitted_no_onboarding_pki_protocols or [])
        and parent.is_active
        and not parent.is_management_ca
        and (parent.is_issuing_ca or parent.ca_type == CaModel.CaTypeChoice.KEYLESS)
        and parent.ca_type != CaModel.CaTypeChoice.AUTOGEN_ROOT
        and parent.ca_certificate_model is not None
    )


class ChildImportForm(IssuingCaAddFileImportPkcs12Form):
    """Require the selected parent in addition to the normal import checks."""

    child: CaModel

    def __init__(self, *args: Any, parent: CaModel, **kwargs: Any) -> None:
        """Bind the parent from the authorized view."""
        super().__init__(*args, **kwargs)
        self.parent = parent

    def _prepare_ca_import(
        self, cleaned_data: dict[str, Any], credential: CredentialSerializer, cert: x509.Certificate
    ) -> None:
        super()._prepare_ca_import(cleaned_data, credential, cert)
        chain = list(credential.additional_certificates or [])
        issuer = self.parent.get_certificate()
        if not chain or issuer is None or chain[0] != issuer or cert == issuer:
            self._raise_validation_error(_('Include the selected parent as the first issuer in the certificate chain.'))
        try:
            cert.verify_directly_issued_by(issuer)
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
            self._raise_validation_error(_('The selected parent did not directly issue this certificate.'))

    def _create_keyless_parent_hierarchy(self, _cert: x509.Certificate, _chain: list[x509.Certificate]) -> CaModel:
        """Use the verified record without duplicating a managed parent as a keyless CA."""
        return self.parent

    @transaction.atomic
    def save(self) -> CaModel:
        """Remember the imported record for return navigation."""
        self.child = super().save()
        return self.child


class ImportChild(IssuingCaFileImportView):
    """Keep the original permission, transaction, import policy and creation audit."""

    form_class = ChildImportForm
    template_name = 'home/topology/create.html'

    def get_form_kwargs(self) -> dict[str, Any]:
        """Recheck the URL parent on every request and ignore unrelated wizard role state."""
        parent = get_object_or_404(CaModel.objects.select_for_update(), pk=self.kwargs['pk'])
        if not accepts_child(parent):
            raise Http404
        self.extra_context = {
            'heading': _('Import child issuing CA'),
            'parent': parent,
            'cancel': reverse('home:authority', args=[parent.pk]),
        }
        return super().get_form_kwargs() | {'parent': parent, 'ca_role': CaModel.CaRole.ISSUING}

    def form_valid(
        self, form: IssuingCaAddFileImportPkcs12Form | IssuingCaAddFileImportSeparateFilesForm
    ) -> HttpResponse:
        """Return to the child row only after a successful audited save."""
        if not isinstance(form, ChildImportForm):
            raise Http404
        response = super().form_valid(form)
        if response.status_code != HTTPStatus.FOUND:
            return response
        if self.request.headers.get('X-Topology-Panel'):
            return JsonResponse({'created': form.child.pk}, status=HTTPStatus.CREATED)
        return HttpResponseRedirect(reverse('home:authority', args=[form.parent.pk], query={'child': form.child.pk}))

    def form_invalid(
        self, form: IssuingCaAddFileImportPkcs12Form | IssuingCaAddFileImportSeparateFilesForm
    ) -> HttpResponse:
        """Retain the upload in the browser while correcting validation errors."""
        if self.request.headers.get('X-Topology-Panel'):
            return _errors(form)
        return super().form_invalid(form)
