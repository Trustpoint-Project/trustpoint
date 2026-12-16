# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared request configuration for DevOwnerID enrollment."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from django.db import transaction

from management.models.audit_log import AuditLog
from pki.authorization import PkiSecurityAuthorization
from pki.models import CaModel, RemoteIssuedCredentialModel
from pki.models.certificate import CertificateModel
from pki.models.credential import (
    CertificateChainOrderModel,
    CredentialModel,
    IDevIDReferenceModel,
    PrimaryCredentialCertificate,
)
from pki.services.cmp_enrollment import enroll_cmp
from pki.services.est_enrollment import enroll_est
from pki.services.external_csr import build_external_csr, certificate_matches_credential
from pki.services.key_generation import generate_pending_credential
from pki.services.management_issuance import (
    external_ca_cmp_context_kwargs,
    external_ca_est_context_kwargs,
    key_type_for_management_ca,
    sign_certificate_request,
)
from pki.util.certificate_request import build_request_data

if TYPE_CHECKING:
    import logging
    from collections.abc import Callable

    from pki.models.cert_profile import CertificateProfileModel
    from request.request_context import CmpCertificateRequestContext, EstCertificateRequestContext


def record_dev_owner_id_created(
    credential: RemoteIssuedCredentialModel,
    actor: Any = None,
) -> None:
    """Record creation of a DevOwnerID trust anchor in the audit chain."""
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.CREDENTIAL_ISSUED,
        target=credential,
        target_display=f'DevOwnerID: {credential.common_name or credential.pk}',
        actor=actor,
        details={'credential_type': 'DEV_OWNER_ID'},
    )


@transaction.atomic
def create_pending_dev_owner_id(management_ca: CaModel) -> RemoteIssuedCredentialModel:
    """Generate a managed key and a pending DevOwnerID for a management CA."""
    PkiSecurityAuthorization().check(management_ca)
    credential_model = generate_pending_credential(
        alias=f'dev-owner/{uuid4().hex}',
        key_type=key_type_for_management_ca(management_ca),
        credential_type=CredentialModel.CredentialTypeChoice.DEV_OWNER_ID,
    )
    return RemoteIssuedCredentialModel.objects.create(
        common_name='',
        issued_credential_type=RemoteIssuedCredentialModel.RemoteIssuedCredentialType.DEV_OWNER_ID,
        certificate_profile=None,
        credential=credential_model,
        ca=management_ca,
    )


def _is_directly_issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Return whether ``issuer`` directly signed ``certificate``."""
    try:
        certificate.verify_directly_issued_by(issuer)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError):
        return False
    return True


def _persist_issuer_chain(
    credential: CredentialModel,
    primary_certificate: CertificateModel,
    leaf: x509.Certificate,
    candidates: list[x509.Certificate],
) -> None:
    """Persist the issuer path issuer-first, following the actual issuer links."""
    issuers: list[x509.Certificate] = []
    remaining = [cert for cert in candidates if cert != leaf]
    current = leaf
    while remaining:
        issuer = next((cert for cert in remaining if _is_directly_issued_by(current, cert)), None)
        if issuer is None:
            break
        issuers.append(issuer)
        remaining.remove(issuer)
        current = issuer
    if not issuers:
        # Keep certificates whose signatures this backend cannot verify.
        issuers = remaining
    for order, issuer in enumerate(issuers):
        CertificateChainOrderModel.objects.create(
            credential=credential,
            certificate=CertificateModel.save_certificate(issuer),
            primary_certificate=primary_certificate,
            order=order,
        )


@transaction.atomic
def _persist_owner_credential_enrollment(  # noqa: PLR0913
    context: Any,
    pending_issued: RemoteIssuedCredentialModel,
    issued_cert: x509.Certificate,
    *,
    logger: logging.Logger,
    domain_credential: bool,
    issuer_chain: list[x509.Certificate] | None = None,
    on_issued: Callable[[], None] | None = None,
) -> None:
    """Validate the issued certificate against the pending key and persist it with role metadata."""
    signing_credential = CredentialModel.objects.select_for_update().get(pk=pending_issued.credential_id)
    if signing_credential.certificate_id is not None:
        msg = 'This credential already has a certificate.'
        raise ValueError(msg)
    pending_issued.credential = signing_credential
    if not certificate_matches_credential(issued_cert, signing_credential):
        msg = 'The upstream certificate does not match the pending key.'
        raise ValueError(msg)
    try:
        is_ca = issued_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    csr = context.cert_requested
    if not isinstance(csr, x509.CertificateSigningRequest):
        msg = 'Enrollment did not produce a CSR request.'
        raise TypeError(msg)
    requested_ca = any(isinstance(ext.value, x509.BasicConstraints) and ext.value.ca for ext in csr.extensions)
    if is_ca != requested_ca:
        msg = 'The upstream certificate CA role does not match the request.'
        raise ValueError(msg)

    cert_model = CertificateModel.save_certificate(issued_cert)
    signing_credential.certificate = cert_model
    signing_credential.save()
    PrimaryCredentialCertificate.objects.get_or_create(
        credential=signing_credential,
        certificate=cert_model,
        defaults={'is_primary': True},
    )
    pending_issued.common_name = cert_model.common_name or pending_issued.common_name
    pending_issued.certificate_profile = context.certificate_profile_model
    pending_issued.save(update_fields=['common_name', 'certificate_profile'])
    _persist_issuer_chain(signing_credential, cert_model, issued_cert, issuer_chain or [])
    if not domain_credential:
        _store_idevid_references(pending_issued, issued_cert, cert_model, logger)
    if on_issued is not None:
        on_issued()


def _store_idevid_references(
    pending_issued: RemoteIssuedCredentialModel,
    issued_cert: x509.Certificate,
    cert_model: CertificateModel,
    logger: logging.Logger,
) -> None:
    """Persist the IDevID references in an issued DevOwnerID certificate."""
    try:
        san_ext = issued_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for san in san_ext.value:
            if isinstance(san, x509.UniformResourceIdentifier) and san.value.startswith('dev-owner:'):
                IDevIDReferenceModel.objects.get_or_create(
                    dev_owner_id=pending_issued,
                    idevid_ref=san.value,
                    defaults={'dev_owner_id_certificate': cert_model},
                )
    except x509.ExtensionNotFound:
        logger.warning(
            'Issued DevOwnerID certificate for "%s" has no SAN; no IDevID refs stored.',
            pending_issued.common_name,
        )


def enroll_owner_credential_est(
    context: EstCertificateRequestContext,
    pending_issued: RemoteIssuedCredentialModel,
    *,
    logger: logging.Logger,
    domain_credential: bool = False,
    on_issued: Callable[[], None] | None = None,
) -> None:
    """Enroll with the pending key via EST, then persist the certificate."""
    if context.certificate_profile_model is None:
        msg = 'A certificate profile is required for owner credential enrollment.'
        raise ValueError(msg)
    context.owner_credential = pending_issued.credential
    issued_cert, issuer_chain = enroll_est(context)
    _persist_owner_credential_enrollment(
        context,
        pending_issued,
        issued_cert,
        logger=logger,
        domain_credential=domain_credential,
        issuer_chain=issuer_chain,
        on_issued=on_issued,
    )


def enroll_owner_credential_cmp(
    context: CmpCertificateRequestContext,
    pending_issued: RemoteIssuedCredentialModel,
    *,
    logger: logging.Logger,
    sender_kid: int | None = None,
    on_issued: Callable[[], None] | None = None,
) -> None:
    """Enroll with the pending key via CMP, then persist the certificate."""
    if context.certificate_profile_model is None:
        msg = 'A certificate profile is required for owner credential enrollment.'
        raise ValueError(msg)
    context.owner_credential = pending_issued.credential
    issued_cert, issuer_chain = enroll_cmp(context, sender_kid=sender_kid)
    _persist_owner_credential_enrollment(
        context,
        pending_issued,
        issued_cert,
        logger=logger,
        domain_credential=False,
        issuer_chain=issuer_chain,
        on_issued=on_issued,
    )


def persist_owner_credential_certificate(  # noqa: PLR0913
    pending_issued: RemoteIssuedCredentialModel,
    cert_profile: CertificateProfileModel,
    csr: x509.CertificateSigningRequest,
    issued_cert: x509.Certificate,
    chain: list[x509.Certificate],
    *,
    logger: logging.Logger,
) -> None:
    """Persist an externally issued DevOwnerID certificate for a pending key."""
    context = SimpleNamespace(cert_requested=csr, certificate_profile_model=cert_profile)
    _persist_owner_credential_enrollment(
        context,
        pending_issued,
        issued_cert,
        logger=logger,
        domain_credential=False,
        issuer_chain=chain,
    )


def issue_owner_credential_from_management_ca(  # noqa: PLR0913 - Issuance inputs and audit callback
    pending_issued: RemoteIssuedCredentialModel,
    cert_profile: CertificateProfileModel,
    content: dict[str, Any],
    ca: CaModel,
    *,
    logger: logging.Logger,
    on_issued: Callable[[], None] | None = None,
) -> None:
    """Issue a DevOwnerID locally or request it from an external management CA."""
    if ca.is_issuing_ca:
        csr = build_external_csr(pending_issued.credential, cert_profile, content, allow_ca=True)
        issued_cert, issuer_chain = sign_certificate_request(csr, cert_profile, ca)
        local_context = SimpleNamespace(cert_requested=csr, certificate_profile_model=cert_profile)
        _persist_owner_credential_enrollment(
            local_context,
            pending_issued,
            issued_cert,
            logger=logger,
            domain_credential=False,
            issuer_chain=issuer_chain,
            on_issued=on_issued,
        )
        return

    if ca.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA:
        from request.request_context import EstCertificateRequestContext  # noqa: PLC0415

        est_context = EstCertificateRequestContext(
            **external_ca_est_context_kwargs(
                ca,
                cert_profile,
                allow_ca_certificate_request=True,
                external_profile=False,
            )
        )
        est_context.request_data = build_request_data(content)
        enroll_owner_credential_est(est_context, pending_issued, logger=logger, on_issued=on_issued)
        return

    if ca.ca_type == CaModel.CaTypeChoice.REMOTE_CMP_RA:
        from request.request_context import CmpCertificateRequestContext  # noqa: PLC0415

        cmp_context = CmpCertificateRequestContext(
            **external_ca_cmp_context_kwargs(
                ca,
                cert_profile,
                allow_ca_certificate_request=True,
                external_profile=False,
            )
        )
        cmp_context.request_data = build_request_data(content)
        enroll_owner_credential_cmp(
            cmp_context,
            pending_issued,
            logger=logger,
            sender_kid=ca.cmp_sender_kid,
            on_issued=on_issued,
        )
        return

    msg = f'Management CA type {ca.get_ca_type_display()} cannot issue DevOwnerID certificates.'
    raise ValueError(msg)
