# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Issue Web UI credentials through the shared device issuance pipeline."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography import x509
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

from onboarding.authorization import PermittedProtocolsAuthorization
from pki.util.keys import KeyGenerator
from request.authorization import ManualAuthorization
from request.operation_processor.issue_cred import CredentialIssueProcessor
from request.request_context import ManualCredentialRequestContext
from web_ui_automation.issuance import PreparedCredential
from web_ui_automation.schema import get_certificate_profile_slug

if TYPE_CHECKING:
    from trustpoint_core.serializer import PrivateKeySerializer

    from web_ui_automation.models import WebUiAutomationAssignedProfile


class TrustpointIssuanceAdapter:
    """Issue a device credential using its domain and the configured certificate profile."""

    def prepare_onboarding(self, assignment: WebUiAutomationAssignedProfile) -> PreparedCredential:
        """Issue the initial credential with a new key."""
        return self._issue(assignment)

    def prepare_renewal(self, assignment: WebUiAutomationAssignedProfile) -> PreparedCredential:
        """Issue a replacement credential using the current key."""
        if assignment.issued_credential is None or not assignment.issued_credential.credential.private_key:
            raise ValidationError(_('The existing credential has no exportable private key.'))
        return self._issue(assignment, assignment.issued_credential.credential.get_private_key_serializer())

    @staticmethod
    def _issue(
        assignment: WebUiAutomationAssignedProfile, private_key: PrivateKeySerializer | None = None
    ) -> PreparedCredential:
        device = assignment.automation_device.device
        if device is None or device.domain is None:
            raise ValidationError(_('The Web UI automation device needs a domain.'))

        try:
            PermittedProtocolsAuthorization().check(device)
            key = private_key if private_key is not None else KeyGenerator.generate_private_key(domain=device.domain)
            request = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, device.common_name)]))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(device.common_name)]), critical=False)
            )
            context = ManualCredentialRequestContext(
                device=device,
                domain=device.domain,
                cert_profile_str=get_certificate_profile_slug(assignment.workflow_definition.profile),
                cert_requested=request.public_key(key.as_crypto().public_key()),
                private_key=key,
            )
            ManualAuthorization().authorize(context)
            CredentialIssueProcessor().process_operation(context)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc

        if context.issued_credential is None:
            raise ValidationError(_('The issuance pipeline did not return a credential.'))
        return PreparedCredential(
            issued_credential=context.issued_credential,
            candidate_certificate=context.issued_credential.credential.certificate_or_error,
        )
