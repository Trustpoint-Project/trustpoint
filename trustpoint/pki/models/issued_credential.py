# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""A model for issued credentials."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography.hazmat.primitives import hashes
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_stubs_ext.db.models import TypedModelMeta

from pki.models.certificate import RevokedCertificateModel
from util.db import CustomDeleteActionModel

if TYPE_CHECKING:
    from cryptography import x509
    from trustpoint_core.serializer import CredentialSerializer

    from devices.models import DeviceModel
    from pki.models.certificate import CertificateModel
    from pki.models.credential import CredentialModel  # noqa: F401
    from pki.models.domain import DomainModel


class IssuedCredentialModel(CustomDeleteActionModel):
    """Model for credentials and certificates issued to a device by the Trustpoint.

    Each instance must have a ``device`` FK set.  For credentials owned by a CA or
    a DevOwnerID, use :class:`RemoteIssuedCredentialModel` instead.
    """

    class IssuedCredentialType(models.IntegerChoices):
        """The type of the credential."""

        DOMAIN_CREDENTIAL = 0, _('Domain Credential')
        APPLICATION_CREDENTIAL = 1, _('Application Credential')

    id = models.AutoField(primary_key=True)

    common_name = models.CharField(verbose_name=_('Common Name'), max_length=255)
    issued_credential_type = models.IntegerField(choices=IssuedCredentialType, verbose_name=_('Credential Type'))
    certificate_profile = models.ForeignKey('pki.CertificateProfileModel', on_delete=models.PROTECT, related_name='+')
    credential = models.OneToOneField(
        'pki.CredentialModel',
        verbose_name=_('Credential'),
        on_delete=models.CASCADE,
        related_name='issued_credential',
        null=False,
        blank=False,
    )
    device = models.ForeignKey(
        'devices.DeviceModel',
        verbose_name=_('Device'),
        on_delete=models.PROTECT,
        related_name='issued_credentials',
        null=False,
        blank=False,
    )
    domain = models.ForeignKey(
        'pki.DomainModel',
        verbose_name=_('Domain'),
        on_delete=models.PROTECT,
        related_name='issued_credentials',
        null=True,
        blank=True,
    )

    renewed_from = models.ForeignKey(
        'self',
        verbose_name=_('Renewed from'),
        help_text=_('Previous credential explicitly replaced by this renewal.'),
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='renewals',
    )

    created_at = models.DateTimeField(verbose_name=_('Created'), auto_now_add=True)

    class Meta(TypedModelMeta):
        """Meta class configuration."""

    def __str__(self) -> str:
        """Returns a human-readable string representation."""
        return f'IssuedCredentialModel(common_name={self.common_name})'

    @property
    def issued_using_cert_profile(self) -> str:
        """Derive the legacy API/display label from the authoritative profile reference."""
        return self.certificate_profile.display_name or self.certificate_profile.unique_name

    def clean(self) -> None:
        """Validate that the device FK is set."""
        if self.device_id is None:
            raise ValidationError(_('device must be set.'))

    def revoke(self) -> None:
        """Revokes all active certificates associated with this credential."""
        from pki.services.revocation import resolve_revocation_ca, revoke_certificates  # noqa: PLC0415

        domain = self.domain
        ca = domain.issuing_ca if domain is not None else None
        certificates = list(self.credential.certificates.all())
        now = timezone.now()
        if any(
            resolve_revocation_ca(certificate, ca) is None
            for certificate in certificates
            if certificate.not_valid_after > now
        ):
            msg = _('Cannot revoke a credential certificate without a known issuing CA.')
            raise ValidationError(msg)
        revoke_certificates(
            certificates,
            reason=RevokedCertificateModel.ReasonCode.CESSATION,
            ca=ca,
            only_unexpired=True,
        )

    def pre_delete(self) -> None:
        """Revoke all active certificates and delete the credential."""
        self.revoke()
        self.credential.delete()  # this will also delete the IssuedCredentialModel via cascade

    def is_valid_domain_credential(self) -> tuple[bool, str]:
        """Determines if this issued credential is valid for enrolling new application credentials.

        This method performs the following checks:
          1. The IssuedCredentialModel type must be of type DOMAIN_CREDENTIAL.
          2. The credential must be of type ISSUED_CREDENTIAL.
          3. A primary certificate must exist.
          4. The certificate's status must be 'OK'.

        Returns:
            tuple[bool, str]: A tuple where:
                          - The first value is True if the credential meets all criteria, False otherwise.
                          - The second value is a reason string explaining why the credential is invalid.
        """
        if self.issued_credential_type != IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL:
            return False, 'Invalid issued credential type: Must be DOMAIN_CREDENTIAL.'

        result, reason = self.credential.is_valid_issued_credential()
        if not result:
            return False, reason

        return True, 'Valid domain credential.'

    @staticmethod
    def get_credential_for_certificate(cert: x509.Certificate) -> IssuedCredentialModel:
        """Retrieve an IssuedCredentialModel instance for the given certificate.

        :param cert: x509.Certificate to search for.
        :return: The corresponding IssuedCredentialModel instance.
        :raises DoesNotExist: if no matching issued credential is found.
        """
        cert_fingerprint = cert.fingerprint(hashes.SHA256()).hex().upper()
        issued_credential = (
            IssuedCredentialModel.objects.filter(
                credential__certificates__sha256_fingerprint=cert_fingerprint,
            )
            .select_related('credential', 'device')
            .first()
        )

        if issued_credential is None:
            error_message = f'No issued credential found for certificate with fingerprint {cert_fingerprint}'
            raise IssuedCredentialModel.DoesNotExist(error_message)

        presented = issued_credential.credential.certificates.get(sha256_fingerprint=cert_fingerprint)
        if presented.certificate_status != presented.CertificateStatus.OK:
            error_message = 'The presented certificate is not active.'
            raise IssuedCredentialModel.DoesNotExist(error_message)

        return issued_credential

    @staticmethod
    def get_credential_for_serial_number(
        domain: DomainModel, device: DeviceModel, serial_number: str, *, issuer_bytes: str | None = None
    ) -> IssuedCredentialModel:
        """Return the unambiguous credential for a certificate in the given device and domain."""
        filters = {'credential__certificates__serial_number': serial_number}
        if issuer_bytes is not None:
            filters['credential__certificates__issuer_public_bytes'] = issuer_bytes
        return IssuedCredentialModel.objects.filter(domain=domain, device=device, **filters).distinct().get()


class RemoteIssuedCredentialModel(CustomDeleteActionModel):
    """Model for credentials issued to a CA, a DevOwnerID, or a device via a remote/RA CA."""

    class RemoteIssuedCredentialType(models.IntegerChoices):
        """The type of the credential."""

        DOMAIN_CREDENTIAL = 0, _('Domain Credential')
        DEV_OWNER_ID = 2, _('DevOwnerID')
        LOCAL_CA = 3, _('Local CA')
        RA_DEVICE = 4, _('RA Device')

    id = models.AutoField(primary_key=True)

    common_name = models.CharField(verbose_name=_('Common Name'), max_length=255)
    issued_credential_type = models.IntegerField(
        choices=RemoteIssuedCredentialType,
        verbose_name=_('Credential Type'),
    )
    certificate_profile = models.ForeignKey(
        'pki.CertificateProfileModel',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='+',
        help_text=_('Empty for imported DevOwnerID credentials without an issuance profile.'),
    )
    credential = models.OneToOneField(
        'pki.CredentialModel',
        verbose_name=_('Credential'),
        on_delete=models.CASCADE,
        related_name='remote_issued_credential',
        null=False,
        blank=False,
    )
    ca = models.ForeignKey(
        'pki.CaModel',
        verbose_name=_('CA'),
        on_delete=models.PROTECT,
        related_name='remote_issued_credentials',
        null=True,
        blank=True,
    )
    device = models.ForeignKey(
        'devices.DeviceModel',
        verbose_name=_('Device'),
        on_delete=models.PROTECT,
        related_name='remote_issued_credentials',
        null=True,
        blank=True,
    )
    domain = models.ForeignKey(
        'pki.DomainModel',
        verbose_name=_('Domain'),
        on_delete=models.PROTECT,
        related_name='remote_issued_credentials',
        null=True,
        blank=True,
    )

    created_at = models.DateTimeField(verbose_name=_('Created'), auto_now_add=True)

    class Meta(TypedModelMeta):
        """Meta class configuration."""

    def __str__(self) -> str:
        """Returns a human-readable string representation."""
        return f'RemoteIssuedCredentialModel(common_name={self.common_name})'

    @property
    def issued_using_cert_profile(self) -> str:
        """Derive the display label; imported credentials have no issuance profile."""
        if self.certificate_profile is None:
            return ''
        return self.certificate_profile.display_name or self.certificate_profile.unique_name

    def clean(self) -> None:
        """Validate that a credential has exactly one owner (ca or device) unless it is a DevOwnerID."""
        if self.issued_credential_type == self.RemoteIssuedCredentialType.DEV_OWNER_ID:
            if self.device_id is not None:
                raise ValidationError(_('A DevOwnerID cannot belong to a device.'))
            # Imported DevOwnerIDs have no issuance profile or management CA; managed ones require a profile.
            if self.certificate_profile_id is None and self.ca_id is not None:
                raise ValidationError(
                    {'certificate_profile': _('A certificate profile is required for enrolled credentials.')}
                )
            return
        owners = [self.ca_id, self.device_id]
        set_count = sum(1 for o in owners if o is not None)
        if set_count == 0:
            raise ValidationError(_('One of ca or device must be set.'))
        if set_count > 1:
            raise ValidationError(_('Only one of ca or device may be set.'))
        if self.certificate_profile_id is None:
            raise ValidationError(
                {'certificate_profile': _('A certificate profile is required for enrolled credentials.')}
            )

    def pre_delete(self) -> None:
        """Delete the underlying credential (cascades back to this model)."""
        self.credential.delete()

    def is_valid_domain_credential(self) -> tuple[bool, str]:
        """Return whether this remote credential may enroll new application credentials."""
        if self.issued_credential_type != RemoteIssuedCredentialModel.RemoteIssuedCredentialType.DOMAIN_CREDENTIAL:
            return False, 'Invalid issued credential type: Must be DOMAIN_CREDENTIAL.'
        return self.credential.is_valid_issued_credential()

    @staticmethod
    def get_credential_for_certificate(cert: x509.Certificate) -> RemoteIssuedCredentialModel:
        """Return the remote credential holding the given active certificate."""
        cert_fingerprint = cert.fingerprint(hashes.SHA256()).hex().upper()
        remote_credential = (
            RemoteIssuedCredentialModel.objects.filter(
                credential__certificates__sha256_fingerprint=cert_fingerprint,
            )
            .select_related('credential', 'device')
            .first()
        )
        if remote_credential is None:
            error_message = f'No remote issued credential found for certificate with fingerprint {cert_fingerprint}'
            raise RemoteIssuedCredentialModel.DoesNotExist(error_message)

        presented = remote_credential.credential.certificates.get(sha256_fingerprint=cert_fingerprint)
        if presented.certificate_status != presented.CertificateStatus.OK:
            error_message = 'The presented certificate is not active.'
            raise RemoteIssuedCredentialModel.DoesNotExist(error_message)
        return remote_credential

    @staticmethod
    def get_credential_for_serial_number(
        domain: DomainModel, device: DeviceModel, serial_number: str, *, issuer_bytes: str | None = None
    ) -> RemoteIssuedCredentialModel:
        """Return the unambiguous credential for a certificate in the given device and domain."""
        filters = {'credential__certificates__serial_number': serial_number}
        if issuer_bytes is not None:
            filters['credential__certificates__issuer_public_bytes'] = issuer_bytes
        return RemoteIssuedCredentialModel.objects.filter(domain=domain, device=device, **filters).distinct().get()

    @classmethod
    def create_imported_dev_owner_id(
        cls,
        common_name: str,
        credential_serializer: CredentialSerializer,
    ) -> RemoteIssuedCredentialModel:
        """Store an imported DevOwnerID and its IDevID SAN references."""
        from pki.models.credential import CredentialModel, IDevIDReferenceModel  # noqa: PLC0415
        from util.field import get_certificate_name  # noqa: PLC0415

        owner_cert = credential_serializer.certificate
        if owner_cert is None:
            err_msg = _('The provided credential is not a valid DevOwnerID; it does not contain a certificate.')
            raise ValidationError(err_msg)
        idevid_refs = cls.owner_id_references(owner_cert)

        if not common_name:
            common_name = get_certificate_name(owner_cert) or ''

        credential_model = CredentialModel.save_credential_serializer(
            credential_serializer=credential_serializer,
            credential_type=CredentialModel.CredentialTypeChoice.DEV_OWNER_ID,
        )
        dev_owner_id = cls.objects.create(
            common_name=common_name,
            issued_credential_type=cls.RemoteIssuedCredentialType.DEV_OWNER_ID,
            certificate_profile=None,
            credential=credential_model,
        )

        # Link each reference to the certificate whose SAN contained it.
        dev_owner_id_cert_model = credential_model.certificate
        for idevid_ref in idevid_refs:
            IDevIDReferenceModel.objects.create(
                dev_owner_id=dev_owner_id,
                idevid_ref=idevid_ref,
                dev_owner_id_certificate=dev_owner_id_cert_model,
            )

        return dev_owner_id

    @staticmethod
    def owner_id_references(owner_cert: x509.Certificate) -> set[str]:
        """Validate a DevOwnerID certificate and return its IDevID SAN references."""
        from cryptography import x509  # noqa: PLC0415

        # Extract the IDevID references from the SAN of the DevOwnerID certificate
        # Reference URI format: 'dev-owner:<IDevID_Subj_SN>.<IDevID_x509_SN>.<IDevID_SHA256_Fingerpr>'
        idevid_refs: set[str] = set()
        try:
            san_extension = owner_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound as e:
            err_msg = _('The provided certificate is not a valid DevOwnerID; it does not contain a SAN extension.')
            raise ValidationError(err_msg) from e

        for san in san_extension.value:
            if isinstance(san, x509.UniformResourceIdentifier) and san.value.startswith('dev-owner:'):
                idevid_refs.add(san.value)
        if not idevid_refs:
            raise ValidationError(
                _(
                    'The provided certificate is not a valid DevOwnerID; '
                    'it does not contain a valid IDevID reference in the SAN.'
                )
            )

        return idevid_refs


IssuedCredentialLike = IssuedCredentialModel | RemoteIssuedCredentialModel


def get_credential_for_certificate(cert: x509.Certificate) -> IssuedCredentialLike:
    """Return the local or remote credential that holds the given active certificate."""
    for model in (IssuedCredentialModel, RemoteIssuedCredentialModel):
        try:
            return model.get_credential_for_certificate(cert)
        except (model.DoesNotExist, TypeError):
            continue
    fingerprint = cert.fingerprint(hashes.SHA256()).hex().upper()
    msg = f'No issued credential found for certificate with fingerprint {fingerprint}'
    raise IssuedCredentialModel.DoesNotExist(msg)


def get_credential_for_serial_number(
    domain: DomainModel, device: DeviceModel, serial_number: str, *, issuer_bytes: str | None = None
) -> IssuedCredentialLike:
    """Return a single matching credential across local and upstream issuance."""
    matches: list[IssuedCredentialLike] = []
    for model in (IssuedCredentialModel, RemoteIssuedCredentialModel):
        try:
            if issuer_bytes is None:
                matches.append(model.get_credential_for_serial_number(domain, device, serial_number))
            else:
                matches.append(
                    model.get_credential_for_serial_number(domain, device, serial_number, issuer_bytes=issuer_bytes)
                )
        except model.DoesNotExist:
            continue
        except model.MultipleObjectsReturned as exc:
            msg = 'More than one issued credential matches this certificate.'
            raise IssuedCredentialModel.DoesNotExist(msg) from exc
    if len(matches) == 1:
        return matches[0]
    msg = f'No unambiguous issued credential found for certificate with serial {serial_number}'
    raise IssuedCredentialModel.DoesNotExist(msg)


def get_credential_for_certificate_model(certificate_model: CertificateModel) -> IssuedCredentialLike | None:
    """Return the local or remote credential whose primary certificate is the given model."""
    for model in (IssuedCredentialModel, RemoteIssuedCredentialModel):
        try:
            found = (
                model.objects.filter(credential__certificate=certificate_model)
                .select_related('domain', 'device', 'credential__certificate')
                .first()
            )
        except (TypeError, ValueError):
            continue
        if found is not None:
            return found
    return None
