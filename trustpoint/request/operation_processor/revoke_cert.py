# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Certificate revocation operation processor classes."""

from django.db import transaction

from cmp.util import PKIFailureInfo
from management.models.audit_log import AuditLog
from pki.models.certificate import CertificateModel
from pki.services.revocation import resolve_revocation_ca, revoke_certificates
from request.request_context import (
    BaseRequestContext,
    BaseRevocationRequestContext,
)
from trustpoint.logger import LoggerMixin

from .base import AbstractOperationProcessor


class CertificateRevocationProcessor(AbstractOperationProcessor):
    """Operation processor for revoking certificates."""

    def process_operation(self, context: BaseRequestContext) -> None:
        """Process the certificate revocation operation."""
        if not isinstance(context, BaseRevocationRequestContext):
            exc_msg = 'Certificate revocation requires a subclass of BaseCertificateRequestContext.'
            raise TypeError(exc_msg)
        # decide which processor to use based on domain configuration
        if context.domain and context.domain.issuing_ca:
            processor = LocalCaCertificateRevocationProcessor()
            return processor.process_operation(context)

        exc_msg = 'No suitable operation processor found for certificate revocation.'
        raise ValueError(exc_msg)


class LocalCaCertificateRevocationProcessor(CertificateRevocationProcessor, LoggerMixin):
    """Operation processor for revoking certificates via a local CA."""

    def process_operation(self, context: BaseRequestContext) -> None:
        """Process the certificate revocation operation."""
        if not isinstance(context, BaseRevocationRequestContext):
            exc_msg = 'Certificate revocation requires a subclass of BaseRevocationRequestContext.'
            raise TypeError(exc_msg)
        if not context.device:
            exc_msg = 'Device must be set in the context to revoke a certificate.'
            raise ValueError(exc_msg)
        if not context.domain:
            exc_msg = 'Domain must be set in the context to revoke a certificate.'
            raise ValueError(exc_msg)
        if not context.credential_to_revoke:
            exc_msg = 'Credential to revoke must be set in the context to revoke a certificate.'
            raise ValueError(exc_msg)

        ca = context.domain.get_issuing_ca_or_value_error()

        credential = context.credential_to_revoke.credential
        cred_cert = credential.certificate_or_error
        resolved_ca = resolve_revocation_ca(cred_cert, ca)
        context.issuer_credential = resolved_ca.get_credential() if resolved_ca is not None else None

        with transaction.atomic():
            revoked = revoke_certificates(
                list(credential.certificates.all()) or [cred_cert],
                reason=context.revocation_reason,
                ca=resolved_ca,
                only_unexpired=True,
            )
            if not revoked:
                exc_msg = (
                    'The certificate is already revoked.'
                    if cred_cert.certificate_status == CertificateModel.CertificateStatus.REVOKED
                    else 'The credential has no remaining certificates eligible for revocation.'
                )
                context.error(exc_msg, http_status=422, cmp_code=PKIFailureInfo.CERT_REVOKED)
                raise ValueError(exc_msg)

            domain_name = context.domain.unique_name
            device_name = context.device.common_name
            protocol = context.protocol if hasattr(context, 'protocol') else 'unknown'
            AuditLog.create_entry(
                operation_type=AuditLog.OperationType.CREDENTIAL_REVOKED,
                target=context.device,
                target_display=f'Device: {device_name} | Domain: {domain_name} | Protocol: {protocol}',
                actor=None,
            )
