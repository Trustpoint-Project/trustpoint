# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Explicit credential renewal preserving the existing identity and profile."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from cryptography import x509
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.utils.translation import gettext as _

from management.models import AuditLog
from pki.models import CredentialModel, IssuedCredentialModel
from pki.services.csr import csr_to_request
from request.authorization.manual import ManualAuthorization
from request.operation_processor import CredentialIssueProcessor
from request.request_context import ManualCredentialRequestContext, ManualIssuanceMethod

if TYPE_CHECKING:
    from pki.models import CertificateModel

RenewalMode = Literal['private_key', 'keyless']


def renewal_mode(credential: CredentialModel) -> RenewalMode | None:
    """Return how a local credential can be manually renewed, if supported."""
    if credential.certificate_id is None or credential.managed_private_key_id is not None:
        return None
    if credential.certificate is None or hasattr(credential.certificate, 'revoked_certificate'):
        return None
    return 'private_key' if credential.private_key else 'keyless'


def credential_renewal_modes(credential_ids: list[int]) -> dict[int, RenewalMode]:
    """Batch the supported renewal mode for visible credential records without decrypting keys."""
    eligible = CredentialModel.objects.filter(
        pk__in=credential_ids,
        certificate_id__isnull=False,
        managed_private_key_id__isnull=True,
        certificate__revoked_certificate__isnull=True,
        issued_credential__renewals__isnull=True,
    )
    modes: dict[int, RenewalMode] = {}
    for pk in eligible.filter(private_key='').values_list('pk', flat=True):
        modes[pk] = 'keyless'
    for pk in eligible.exclude(private_key='').values_list('pk', flat=True):
        modes[pk] = 'private_key'
    return modes


def _san(
    certificate: x509.Certificate | x509.CertificateSigningRequest | x509.CertificateBuilder,
) -> tuple[x509.SubjectAlternativeName, bool] | None:
    """Return the SAN value and critical flag when present."""
    extensions = (
        x509.Extensions(certificate._extensions)  # noqa: SLF001 - builders expose no public extension accessor
        if isinstance(certificate, x509.CertificateBuilder)
        else certificate.extensions
    )
    try:
        extension = extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return None
    return extension.value, extension.critical


def _validate_csr_identity(old_certificate: CertificateModel, csr: x509.CertificateSigningRequest) -> None:
    """Require a renewal CSR to preserve the old certificate subject and SAN exactly."""
    if not old_certificate.subjects_match(csr.subject):
        raise ValidationError(_('The renewal CSR subject must match the existing certificate.'))
    old_san = _san(old_certificate.get_certificate_serializer().as_crypto())
    if old_san != _san(csr):
        raise ValidationError(_('The renewal CSR subject alternative name must match the existing certificate.'))


def _renewal_builder(old_certificate: x509.Certificate) -> x509.CertificateBuilder:
    """Build a certificate request with the existing subject and SAN."""
    builder = x509.CertificateBuilder().subject_name(old_certificate.subject)
    san = _san(old_certificate)
    if san is not None:
        builder = builder.add_extension(san[0], critical=san[1])
    return builder


def _configure_request(
    context: ManualCredentialRequestContext,
    previous: IssuedCredentialModel,
    *,
    mode: RenewalMode,
    key_mode: str | None,
    csr: x509.CertificateSigningRequest | None,
) -> None:
    """Populate the renewal request with either a matching CSR or the preserved identity."""
    old_certificate = previous.credential.certificate
    if old_certificate is None:
        raise ValidationError(_('The existing credential has no primary certificate.'))
    if mode == 'keyless':
        if not isinstance(csr, x509.CertificateSigningRequest):
            raise ValidationError(_('Upload a CSR to renew this keyless credential.'))
        _validate_csr_identity(old_certificate, csr)
        context.cert_requested = csr
        context.csr_strict = True
        context.manual_issuance_method = ManualIssuanceMethod.EXTERNAL_CSR
        csr_to_request(csr)
        return
    if key_mode not in {'reuse', 'new'}:
        raise ValidationError(_('Choose whether to reuse or regenerate the private key.'))
    old_cert = old_certificate.get_certificate_serializer().as_crypto()
    builder = _renewal_builder(old_cert)
    if key_mode == 'reuse':
        if not previous.credential.private_key:
            raise ValidationError(_('The existing private key cannot be reused.'))
        private_key = previous.credential.get_private_key_serializer()
        builder = builder.public_key(private_key.as_crypto().public_key())
        context.private_key = private_key
    context.cert_requested = builder


def _validate_replacement(context: ManualCredentialRequestContext, previous: IssuedCredentialModel) -> None:
    """Reject policy changes to the identity before the issuance processor signs."""
    if context.certificate_profile_model != previous.certificate_profile:
        raise ValidationError(_('The existing certificate profile is no longer allowed for this domain.'))
    builder = context.cert_requested_profile_validated
    original = previous.credential.get_certificate()
    if builder is None or builder._subject_name != original.subject or _san(builder) != _san(original):  # noqa: SLF001
        raise ValidationError(
            _('The current profile changes the subject or alternative names. Issue a new credential instead.')
        )


@transaction.atomic
def renew_issued_credential(
    previous: IssuedCredentialModel,
    *,
    actor: models.Model | None,
    key_mode: str | None = None,
    csr: x509.CertificateSigningRequest | None = None,
) -> IssuedCredentialModel:
    """Explicitly renew one local issuance, preserving its profile, subject and SAN.

    A replacement issuance is created and linked through ``renewed_from``. The previous
    credential remains active so the operator can install the replacement before revoking it.
    """
    locked = IssuedCredentialModel.objects.select_for_update().filter(pk=previous.pk).first()
    if locked is None:
        raise ValidationError(_('The credential to renew does not exist.'))
    previous = locked
    if previous.renewals.exists():
        raise ValidationError(_('This credential already has a renewal. Renew the replacement instead.'))
    if previous.device_id is None or previous.domain is None:
        raise ValidationError(_('The credential has no device or domain.'))
    domain = previous.domain
    if not domain.is_active:
        raise ValidationError(_('The domain is inactive.'))
    old_certificate = previous.credential.certificate
    if old_certificate is None:
        raise ValidationError(_('The existing credential has no primary certificate.'))
    if hasattr(old_certificate, 'revoked_certificate'):
        raise ValidationError(_('Revoked credentials cannot be renewed.'))
    mode = renewal_mode(previous.credential)
    if mode is None:
        raise ValidationError(_('Manual renewal is not available for this credential.'))
    profile = previous.certificate_profile
    if not domain.certificate_profiles.filter(certificate_profile_id=profile.pk).exists():
        raise ValidationError(_('The existing certificate profile is no longer allowed for this domain.'))

    context = ManualCredentialRequestContext(
        device=previous.device,
        domain=domain,
        cert_profile_str=profile.unique_name,
        actor=actor,
        manual_issuance_method=ManualIssuanceMethod.TRUSTPOINT_GENERATED,
    )
    _configure_request(context, previous, mode=mode, key_mode=key_mode, csr=csr)
    ManualAuthorization().authorize(context)
    _validate_replacement(context, previous)
    CredentialIssueProcessor().process_operation(context)
    replacement = context.issued_credential
    if replacement is None:
        raise ValidationError(_('Credential renewal did not produce a replacement.'))
    replacement.renewed_from = previous
    replacement.save(update_fields=['renewed_from'])
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.CREDENTIAL_RENEWED,
        target=previous.device,
        target_display=(
            f'Device: {previous.device.common_name} | Domain: {domain.unique_name} | Credential: {previous.common_name}'
        ),
        actor=actor,
        details={
            'renewed_from_issued_credential_id': previous.pk,
            'issued_credential_id': replacement.pk,
            'key_mode': key_mode if mode == 'private_key' else 'csr',
        },
    )
    return replacement
