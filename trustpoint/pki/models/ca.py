# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Module that contains the CaModel."""

from __future__ import annotations

from datetime import timedelta
from itertools import count
from typing import TYPE_CHECKING, Any, ClassVar

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_q.models import Schedule
from trustpoint_core import oid

from pki.models.certificate import CertificateModel, RevokedCertificateModel
from pki.models.credential import CredentialModel
from pki.models.crl import CrlModel
from pki.models.truststore import TruststoreModel, TruststoreOrderModel
from pki.util.signature_suite import format_signature_suite
from trustpoint.logger import LoggerMixin
from util.db import CustomDeleteActionModel
from util.field import UniqueNameValidator
from util.scheduling import upsert_schedule

if TYPE_CHECKING:
    import datetime as dt

    from django.db.models.query import QuerySet
    from trustpoint_core.serializer import CredentialSerializer

# Minimum CRL cycle interval: approximately 5 minutes (0.0833 hours)
MIN_CRL_CYCLE_INTERVAL_HOURS = 0.0833


class CaModel(LoggerMixin, CustomDeleteActionModel):
    """Generic CA Model representing any Certificate Authority.

    This unified model can represent two types of CAs:
    1. Keyless CAs: CAs where we only have the certificate (no private key).
       Used for trust anchors, upstream CAs, certificate chain validation.
    2. Issuing CAs: CAs managed by Trustpoint that can issue certificates.

    For keyless CAs: Only 'certificate' field is set, 'credential' is null, ca_type is KEYLESS.
    For issuing CAs: 'credential' and 'ca_type' are set, 'certificate' is null.
    """

    class CaTypeChoice(models.IntegerChoices):
        """The CaTypeChoice defines the type of CA.

        Depending on the type, different fields are required:
        - KEYLESS: Only certificate field is set (no private key)
        - LOCAL issuing types: credential field is set, certificate obtained locally
        - REMOTE issuing types: credential field is set, certificate requested remotely
        - REMOTE RA types: no credential/certificate, used for connection to external CAs as Registration Authority
        """

        KEYLESS = -1, _('Keyless CA')
        AUTOGEN_ROOT = 0, _('Auto-Generated Root (Legacy)')
        AUTOGEN = 1, _('Auto-Generated (Legacy)')
        LOCAL_UNPROTECTED = 2, _('Local-Legacy Software')  # Legacy local software-managed CA type
        LOCAL_PKCS11 = 3, _('Local-Managed Backend')  # Current local Trustpoint-managed CA type
        REMOTE_EST_RA = 4, _('Remote-EST-RA')  # Trustpoint = RA
        REMOTE_CMP_RA = 5, _('Remote-CMP-RA')  # Trustpoint = RA
        REMOTE_ISSUING_EST = 6, _('Remote-Issuing-EST')  # Trustpoint = CA
        REMOTE_ISSUING_CMP = 7, _('Remote-Issuing-CMP')  # Trustpoint = CA
        REMOTE_ISSUING_CSR = 8, _('Remote-Issuing-CSR')  # Trustpoint = CA, CSR external issuance
        SELF_SIGNED = 9, _('Self-Signed')

    class CaRole(models.IntegerChoices):
        """The CaRole limits what a CA may be used for.

        Issuing CAs issue certificates for endpoints (devices, agents, domains).
        Management CAs only issue certificates for Trustpoint itself, such as
        TLS server certificates and user authentication client certificates.
        Both roles reuse the same CaTypeChoice values for key storage/enrollment.
        """

        ISSUING = 0, _('Issuing CA')
        MANAGEMENT = 1, _('Management CA')

    unique_name = models.CharField(
        verbose_name=_('CA Name'),
        max_length=100,
        validators=[UniqueNameValidator()],
        unique=True,
        help_text=_('Unique identifier for this CA'),
    )

    parent_ca = models.ForeignKey(
        'self',
        related_name='child_cas',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        verbose_name=_('Parent CA'),
        help_text=_('The parent CA in the hierarchy (issuer of this CA)'),
    )

    is_active = models.BooleanField(_('Active'), default=True, help_text=_('Whether this CA is currently active'))

    created_at = models.DateTimeField(verbose_name=_('Created'), auto_now_add=True)

    updated_at = models.DateTimeField(verbose_name=_('Updated'), auto_now=True)

    # CA type field
    ca_type = models.IntegerField(
        verbose_name=_('CA Type'),
        choices=CaTypeChoice,
        null=True,
        blank=True,
        help_text=_('Type of CA - KEYLESS for keyless CAs'),
    )

    # Role field: issuing CAs serve endpoints, management CAs serve Trustpoint itself
    ca_role = models.IntegerField(
        verbose_name=_('CA Role'),
        choices=CaRole,
        default=CaRole.ISSUING,
        db_index=True,
        help_text=_('Issuing CAs serve endpoints; management CAs only issue Trustpoint management certificates.'),
    )

    # For keyless CAs: certificate without private key
    certificate = models.ForeignKey(
        CertificateModel,
        related_name='keyless_cas',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        verbose_name=_('CA Certificate'),
        help_text=_('The CA certificate (for keyless CAs)'),
    )

    # For issuing CAs: full credential with private key
    credential: models.OneToOneField[CredentialModel | None] = models.OneToOneField(
        CredentialModel,
        related_name='issuing_ca',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        verbose_name=_('Credential'),
        help_text=_('The CA credential with private key (for issuing CAs)'),
    )

    chain_truststore = models.OneToOneField(
        'pki.TruststoreModel',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='issuing_ca',
        verbose_name=_('Chain Truststore'),
        help_text=_('The truststore containing the full certificate chain for this CA.'),
    )

    remote_host = models.CharField(
        verbose_name=_('Remote Host'),
        max_length=253,
        blank=True,
        default='',
        help_text=_('The hostname or IP address of the remote PKI'),
    )

    remote_port = models.PositiveIntegerField(
        verbose_name=_('Remote Port'), blank=True, null=True, help_text=_('The port number of the remote PKI')
    )

    remote_path = models.CharField(
        verbose_name=_('Remote Path'), max_length=255, blank=True, default='', help_text=_('The path on the remote PKI')
    )

    est_username = models.CharField(
        verbose_name=_('EST Username'),
        max_length=128,
        blank=True,
        default='',
        help_text=_('Username for EST authentication'),
    )

    cmp_sender_kid = models.PositiveIntegerField(
        verbose_name=_('CMP Sender KID'),
        blank=True,
        null=True,
        help_text=_('senderKID for CMP shared-secret authentication (e.g. the device ID on a Trustpoint upstream)'),
    )

    onboarding_config = models.ForeignKey(
        'onboarding.OnboardingConfigModel',
        related_name='remote_cas',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        verbose_name=_('Onboarding Config'),
        help_text=_('Onboarding configuration for remote CA connection'),
    )

    no_onboarding_config = models.ForeignKey(
        'onboarding.NoOnboardingConfigModel',
        related_name='remote_cas',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        verbose_name=_('No Onboarding Config'),
        help_text=_('No-onboarding configuration for remote CA connection'),
    )

    crl_cycle_enabled = models.BooleanField(
        _('Enable CRL Cycle Updates'),
        default=False,
        help_text=_('Enable automatic periodic CRL generation for this CA'),
    )

    crl_cycle_interval_hours = models.FloatField(
        _('CRL Cycle Interval (hours)'),
        default=24.0,
        help_text=_('The interval in hours between CRL generations (minimum ~5 minutes)'),
    )

    crl_validity_hours = models.FloatField(
        _('CRL Validity (hours)'),
        default=24.0,
        help_text=_('The validity period in hours for generated CRLs (nextUpdate field)'),
    )

    last_crl_generation_started_at = models.DateTimeField(
        _('Last CRL Generation Started'),
        null=True,
        blank=True,
        help_text=_('Timestamp when the last CRL generation task was started'),
    )

    last_crl_number = models.PositiveBigIntegerField(
        _('Last Issued CRL Number'),
        default=0,
        editable=False,
        help_text=_('High-water mark so deleting a CRL cannot reuse its number'),
    )

    auto_crl_on_revocation_enabled = models.BooleanField(
        _('Auto-Generate CRL on Revocation'),
        default=True,
        help_text=_('Automatically generate a new CRL when a certificate is revoked'),
    )

    class Meta:
        """Meta options for CaModel."""

        verbose_name = _('Certificate Authority')
        verbose_name_plural = _('Certificate Authorities')
        db_table = 'pki_genericcamodel'
        ordering: ClassVar[list[str]] = ['unique_name']
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(
                condition=(
                    models.Q(ca_type=-1, certificate__isnull=False, credential__isnull=True)
                    | models.Q(ca_type__in=[4, 5], credential__isnull=True)
                    | models.Q(ca_type__in=[0, 1, 2, 3, 6, 7, 8, 9], certificate__isnull=True, credential__isnull=False)
                ),
                name='ca_mode_constraint',
                violation_error_message=_('Invalid CA configuration'),
            ),
            models.CheckConstraint(
                condition=(models.Q(ca_role=0) | models.Q(ca_role=1, ca_type__in=[2, 3, 4, 5, 6, 7, 8, 9])),
                name='management_ca_role_constraint',
                violation_error_message=_('Management CAs cannot use this CA type'),
            ),
        ]

    def __str__(self) -> str:
        """Returns a human-readable string that represents this CaModel entry.

        Returns:
            str: Human-readable string that represents this CaModel entry.
        """
        return self.unique_name

    def __repr__(self) -> str:
        """Returns a string representation of the CaModel instance."""
        return f'CaModel({self.unique_name})'

    @property
    def is_issuing_ca(self) -> bool:
        """Returns True if this is an issuing CA (can issue certificates)."""
        return self.ca_type not in (
            self.CaTypeChoice.KEYLESS,
            self.CaTypeChoice.REMOTE_CMP_RA,
            self.CaTypeChoice.REMOTE_EST_RA,
        )

    @property
    def is_management_ca(self) -> bool:
        """Returns True if this CA issues Trustpoint management certificates only."""
        return self.ca_role == self.CaRole.MANAGEMENT

    @property
    def can_issue_endpoint_certificates(self) -> bool:
        """Returns True if this CA may be assigned to endpoint domains/devices."""
        return self.ca_type != self.CaTypeChoice.KEYLESS and not self.is_management_ca

    @property
    def is_keyless_ca(self) -> bool:
        """Returns True if this is a keyless CA, or a remote RA with a certificate."""
        return self.certificate is not None and self.ca_type in (
            self.CaTypeChoice.KEYLESS,
            self.CaTypeChoice.REMOTE_CMP_RA,
            self.CaTypeChoice.REMOTE_EST_RA,
        )

    @property
    def common_name(self) -> str:
        """Returns common name, or a placeholder if missing."""
        if self.is_keyless_ca:
            if self.certificate is not None:
                return self.certificate.common_name
            return f'{self.unique_name} (Certificate missing)'
        if self.credential is not None:
            if self.credential.certificate is not None:
                return self.credential.certificate_or_error.common_name
            return f'{self.unique_name} (Certificate pending)'
        return f'{self.unique_name} (Credential missing)'

    @property
    def subject_public_bytes(self) -> bytes:
        """Returns the subject public bytes from the CA certificate, or b'' if missing."""
        if self.is_keyless_ca:
            if self.certificate is not None:
                return bytes.fromhex(self.certificate.subject_public_bytes)
            return b''
        if self.credential is not None and self.credential.certificate is not None:
            return bytes.fromhex(self.credential.certificate_or_error.subject_public_bytes)
        return b''

    @property
    def ca_certificate_model(self) -> CertificateModel | None:
        """Returns the CA certificate model for both issuing and keyless CAs, or None if missing."""
        if self.is_issuing_ca and self.credential is not None and self.credential.certificate is not None:
            return self.credential.certificate_or_error
        if self.is_keyless_ca and self.certificate is not None:
            return self.certificate
        return None

    def get_certificate(self) -> x509.Certificate | None:
        """Returns the CA certificate (crypto object) for both issuing and keyless CAs, or None if missing."""
        cert_model = self.ca_certificate_model
        if cert_model is not None:
            return cert_model.get_certificate_serializer().as_crypto()
        return None

    def get_credential(self) -> CredentialModel | None:
        """Returns the credential for issuing CAs, or None if not present."""
        if self.is_keyless_ca:
            return None
        return self.credential

    def get_ca_chain_from_truststore(self) -> list[CaModel]:
        """Returns the CA chain from the associated chain_truststore.

        This method validates that the chain_truststore contains certificates that correspond to CAs
        in the hierarchy path, and returns the CA objects in issuing CA to root order.

        Returns:
            list[CaModel]: List of CA models from issuing CA to root CA.

        Raises:
            ValueError: If the chain_truststore is not properly configured or contains invalid certificates.
        """
        if not self.chain_truststore:
            msg = f'CA "{self.unique_name}" has no chain_truststore configured'
            raise ValueError(msg)

        ca_chain = []
        for truststore_order in self.chain_truststore.truststoreordermodel_set.order_by('order'):
            cert = truststore_order.certificate
            try:
                ca = CaModel.objects.get(models.Q(credential__certificate=cert) | models.Q(certificate=cert))
                ca_chain.append(ca)
            except CaModel.DoesNotExist as e:
                msg = f'Certificate in chain_truststore does not correspond to any CA: {cert.common_name}'
                raise ValueError(msg) from e

        ca_chain.reverse()
        return ca_chain

    @classmethod
    def queryset_with_crl_summary(cls) -> QuerySet[CaModel]:
        """Return CAs annotated with active-CRL existence and timestamp."""
        active = CrlModel.objects.filter(ca=models.OuterRef('pk'), is_active=True)
        return cls.objects.annotate(
            has_active_crl=models.Exists(active),
            active_crl_this_update=models.Subquery(active.order_by('-this_update').values('this_update')[:1]),
        )

    @property
    def last_crl_issued_at(self) -> dt.datetime | None:
        """Returns when the last CRL was issued (from active CRL).

        Returns:
            datetime | None: The this_update time of the active CRL, or None if no CRL exists.
        """
        active_crl = self.get_active_crl()
        return active_crl.this_update if active_crl else None

    @property
    def crl_number(self) -> int:
        """Returns the current CRL number (from active CRL).

        Returns:
            int: The CRL number of the active CRL, or 0 if no CRL exists.
        """
        active_crl = self.get_active_crl()
        return active_crl.crl_number if active_crl and active_crl.crl_number else 0

    @property
    def crl_pem(self) -> str:
        """Returns the active CRL in PEM format.

        Returns:
            str: The CRL in PEM format, or empty string if no CRL exists.
        """
        active_crl = self.get_active_crl()
        return active_crl.crl_pem if active_crl else ''

    @property
    def next_crl_generation_scheduled_at(self) -> dt.datetime | None:
        """Returns when the next CRL generation is scheduled.

        Returns:
            datetime | None: The scheduled time for the next CRL generation, or None if not enabled or not scheduled.
        """
        if not self.crl_cycle_enabled:
            return None
        return self.last_crl_generation_started_at

    def clean(self) -> None:
        """Validates that exactly one of certificate or credential is set."""
        super().clean()
        if self.ca_role == self.CaRole.MANAGEMENT:
            if self.ca_type in (
                self.CaTypeChoice.KEYLESS,
                self.CaTypeChoice.AUTOGEN_ROOT,
                self.CaTypeChoice.AUTOGEN,
            ):
                raise ValidationError(_('This CA type cannot be used as a management CA.'))
            if self.pk is not None and self.domains.exists():
                raise ValidationError(_('A CA assigned to a domain cannot be changed to a management CA.'))
        if (
            self.crl_cycle_enabled
            and self.crl_cycle_interval_hours
            and float(self.crl_cycle_interval_hours) < MIN_CRL_CYCLE_INTERVAL_HOURS
        ):
            raise ValidationError({'crl_cycle_interval_hours': _('CRL cycle interval must be at least 5 minutes')})
        if self.crl_validity_hours and float(self.crl_validity_hours) < 1.0:
            raise ValidationError({'crl_validity_hours': _('CRL validity period must be at least 1 hour')})
        if (
            self.crl_cycle_enabled
            and self.crl_cycle_interval_hours
            and self.crl_validity_hours
            and float(self.crl_cycle_interval_hours) > float(self.crl_validity_hours)
        ):
            raise ValidationError(
                {'crl_cycle_interval_hours': _('CRL cycle interval must not exceed the CRL validity period')}
            )
        if self.ca_type in (self.CaTypeChoice.REMOTE_EST_RA, self.CaTypeChoice.REMOTE_CMP_RA):
            self._clean_remote_non_issuing_ca()
        elif self.ca_type in (
            self.CaTypeChoice.REMOTE_ISSUING_EST,
            self.CaTypeChoice.REMOTE_ISSUING_CMP,
            self.CaTypeChoice.REMOTE_ISSUING_CSR,
        ):
            self._clean_remote_issuing_ca()
        else:
            self._clean_local_or_keyless_ca()

    def _clean_remote_non_issuing_ca(self) -> None:
        """Validates remote non-issuing CA fields."""
        if self.credential is not None:
            raise ValidationError(_('Remote CAs cannot have credential.'))
        if self.pk is not None and self.certificate is None:
            raise ValidationError(_('Remote CAs must have certificate set.'))
        if not self.remote_host:
            raise ValidationError(_('Remote host must be set for remote CAs.'))
        if self.remote_port is None:
            raise ValidationError(_('Remote port must be set for remote CAs.'))
        if not self.remote_path:
            raise ValidationError(_('Remote path must be set for remote CAs.'))
        if not (self.onboarding_config or self.no_onboarding_config):
            raise ValidationError(_('Either onboarding or no-onboarding config must be set for remote CAs.'))
        if self.onboarding_config and self.no_onboarding_config:
            raise ValidationError(_('Only one of onboarding or no-onboarding config can be set for remote CAs.'))

    def _clean_remote_issuing_ca(self) -> None:  # noqa: C901
        """Validates remote issuing CA fields."""
        if self.certificate is not None:
            raise ValidationError(_('Remote issuing CAs cannot have certificate set.'))
        # Allow credential to be None for unsaved instances (will be set in form save method)
        if self.pk is not None and self.credential is None:
            raise ValidationError(_('Remote issuing CAs must have credential set.'))
        if self.ca_type is None:
            raise ValidationError(_('ca_type must be set for remote issuing CAs.'))
        if self.ca_type == self.CaTypeChoice.REMOTE_ISSUING_EST and not self.est_username:
            raise ValidationError(_('EST username must be set for remote EST issuing CAs.'))
        if self.ca_type != self.CaTypeChoice.REMOTE_ISSUING_CSR:
            if not self.remote_host:
                raise ValidationError(_('Remote host must be set for remote issuing CAs.'))
            if self.remote_port is None:
                raise ValidationError(_('Remote port must be set for remote issuing CAs.'))
            if not self.remote_path:
                raise ValidationError(_('Remote path must be set for remote issuing CAs.'))
        if self.pk is not None and not (self.onboarding_config or self.no_onboarding_config):
            raise ValidationError(_('Either onboarding or no-onboarding config must be set for remote issuing CAs.'))
        if self.onboarding_config and self.no_onboarding_config:
            raise ValidationError(_('Only one onboarding config can be set for remote issuing CAs.'))

    def _clean_local_or_keyless_ca(self) -> None:
        """Validates local or keyless CA fields."""
        if self.certificate is None and self.credential is None:
            raise ValidationError(_('Either certificate (keyless CA) or credential (issuing CA) must be set.'))
        if self.certificate is not None and self.credential is not None:
            raise ValidationError(_('Cannot set both certificate and credential.'))
        if self.credential is not None and self.ca_type is None:
            raise ValidationError(_('ca_type must be set for issuing CAs.'))
        if self.certificate is not None and self.ca_type != self.CaTypeChoice.KEYLESS:
            raise ValidationError(_('ca_type must be KEYLESS for keyless CAs.'))
        # Remote-only fields should not be set for local/keyless CAs
        if (
            self.remote_host
            or self.remote_port is not None
            or self.remote_path
            or self.est_username
            or self.cmp_sender_kid is not None
        ):
            raise ValidationError(_('Remote fields can only be set for remote CAs.'))

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Override save to ensure validation."""
        self.clean()
        super().save(*args, **kwargs)

    @classmethod
    def create_keyless_ca(
        cls,
        unique_name: str,
        certificate_obj: x509.Certificate,
        parent_ca: CaModel | None = None,
    ) -> CaModel:
        """Creates a new keyless CA from a certificate.

        Args:
            unique_name: The unique name that will be used to identify the CA.
            certificate_obj: The CA certificate as cryptography x509.Certificate.
            parent_ca: Optional parent CA in the hierarchy.

        Returns:
            CaModel: The newly created keyless CA.

        Raises:
            ValidationError: If the certificate is not a valid CA certificate.
        """
        try:
            bc_extension = certificate_obj.extensions.get_extension_for_class(x509.BasicConstraints)
        except x509.ExtensionNotFound as e:
            raise ValidationError(
                _(
                    'The provided certificate is not a valid CA certificate; '
                    'it does not contain a Basic Constraints extension.'
                )
            ) from e

        if not bc_extension.value.ca:
            raise ValidationError(
                _('The provided certificate is not a CA certificate; it is an End Entity certificate.')
            )

        cert_model = CertificateModel.save_certificate(certificate_obj)

        keyless_ca = cls(
            unique_name=unique_name,
            certificate=cert_model,
            parent_ca=parent_ca,
            ca_type=cls.CaTypeChoice.KEYLESS,  # Keyless CAs use KEYLESS type
        )
        keyless_ca.save()
        return keyless_ca

    @classmethod
    def _validate_ca_certificate(cls, ca_cert: x509.Certificate) -> None:
        """Validate that the certificate is suitable for use as a CA.

        Args:
            ca_cert: The certificate to validate.

        Raises:
            ValidationError: If the certificate is not a valid CA certificate.
        """
        try:
            bc_extension = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints)
        except x509.ExtensionNotFound as e:
            raise ValidationError(
                _(
                    'The provided certificate is not a valid CA certificate; '
                    'it does not contain a Basic Constraints extension.'
                )
            ) from e
        if not bc_extension.value.ca:
            raise ValidationError(
                _('The provided certificate is not a CA certificate; it is an End Entity certificate.')
            )

        try:
            key_usage_extension = ca_cert.extensions.get_extension_for_class(x509.KeyUsage)
        except x509.ExtensionNotFound as e:
            raise ValidationError(
                _('The provided certificate is not a CA certificate; KeyUsage extension is required.')
            ) from e

        key_usage = key_usage_extension.value
        if not key_usage.key_cert_sign:
            raise ValidationError(
                _('The provided certificate is not a valid CA certificate; it does not have keyCertSign enabled.')
            )
        if not key_usage.crl_sign:
            raise ValidationError(
                _('The provided certificate is not a valid CA certificate; it does not have cRLSign enabled.')
            )

    @classmethod
    def _generate_unique_name(cls, ca_cert: x509.Certificate) -> str:
        """Generate a unique name from the CA certificate.

        Args:
            ca_cert: The CA certificate.

        Returns:
            The generated unique name.

        Raises:
            ValidationError: If unable to generate a unique name.
        """
        from cryptography.x509.oid import NameOID  # noqa: PLC0415

        try:
            cn_attrs = ca_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            return str(cn_attrs[0].value) if cn_attrs else 'CA'
        except Exception:  # noqa: BLE001
            return 'CA'

    @classmethod
    def _validate_ca_type(cls, ca_type: CaModel.CaTypeChoice) -> None:
        """Validate that the CA type is supported for issuing CAs.

        Args:
            ca_type: The CA type to validate.

        Raises:
            ValueError: If the CA type is not supported.
        """
        ca_types = (
            cls.CaTypeChoice.AUTOGEN_ROOT,
            cls.CaTypeChoice.AUTOGEN,
            cls.CaTypeChoice.LOCAL_UNPROTECTED,
            cls.CaTypeChoice.LOCAL_PKCS11,
            cls.CaTypeChoice.SELF_SIGNED,
            cls.CaTypeChoice.REMOTE_ISSUING_EST,
            cls.CaTypeChoice.REMOTE_ISSUING_CMP,
            cls.CaTypeChoice.REMOTE_ISSUING_CSR,
        )
        if ca_type not in ca_types:
            exc_msg = f'CA Type {ca_type} is not supported for issuing CAs.'
            raise ValueError(exc_msg)

    @classmethod
    def _create_chain_truststore(cls, issuing_ca: CaModel) -> TruststoreModel:
        """Create and populate a truststore for the CA chain.

        Args:
            issuing_ca: The issuing CA model.

        Returns:
            The created truststore model.
        """
        chain = issuing_ca.get_hierarchy_path()
        cert_models = [ca.ca_certificate_model for ca in chain]
        max_length = int(TruststoreModel._meta.get_field('unique_name').max_length or 100)  # noqa: SLF001 - Django model metadata
        name = f'{issuing_ca.unique_name}_chain'
        if len(name) > max_length:
            suffix = f'_{issuing_ca.pk}_chain'
            name = f'{issuing_ca.unique_name[: max_length - len(suffix)]}{suffix}'
        for index in count(1):
            truststore, created = TruststoreModel.objects.get_or_create(
                unique_name=name,
                defaults={'intended_usage': TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN},
            )
            if created:
                break
            suffix = f'_{issuing_ca.pk}_{index}_chain'
            name = f'{issuing_ca.unique_name[: max_length - len(suffix)]}{suffix}'
        for idx, cert in enumerate(cert_models):
            if cert:  # Only add non-None certificates
                TruststoreOrderModel.objects.create(order=idx, certificate=cert, trust_store=truststore)
        return truststore

    @classmethod
    @transaction.atomic
    def create_new_issuing_ca(
        cls,
        credential_serializer: CredentialSerializer,
        ca_type: CaModel.CaTypeChoice | None = None,
        unique_name: str | None = None,
        parent_ca: CaModel | None = None,
    ) -> CaModel:
        """Creates a new Issuing CA model.

        Args:
            credential_serializer:
                The credential as CredentialSerializer instance.
                It will be normalized and validated, if it is a valid credential to be used as an Issuing CA.
            ca_type: The CA type (must be an issuing type, not KEYLESS).
            unique_name:
                The unique name for the CA.
                If not provided, will be auto-generated from certificate common name.
            parent_ca: Optional parent CA in the hierarchy.

        Returns:
            CaModel: The newly created Issuing CA model.

        Raises:
            ValidationError: If the certificate is not a valid CA certificate.
            ValueError: If the CA type is not supported
        """
        if ca_type is None:
            msg = 'Must specify ca_type parameter.'
            raise ValueError(msg)

        ca_cert = credential_serializer.certificate
        if not ca_cert:
            raise ValidationError(_('The provided credential is not a valid CA; it does not contain a certificate.'))

        cls._validate_ca_certificate(ca_cert)
        cls._validate_ca_type(ca_type)

        if unique_name is None:
            unique_name = cls._generate_unique_name(ca_cert)

        credential_model = CredentialModel.save_credential_serializer(
            credential_serializer=credential_serializer, credential_type=CredentialModel.CredentialTypeChoice.ISSUING_CA
        )

        issuing_ca = cls(
            unique_name=unique_name,
            credential=credential_model,
            ca_type=ca_type,
            parent_ca=parent_ca,
        )
        issuing_ca.save()

        truststore = cls._create_chain_truststore(issuing_ca)
        issuing_ca.chain_truststore = truststore
        issuing_ca.save(update_fields=['chain_truststore'])

        return issuing_ca

    def _issue_crl(self, crl_validity_hours: float = 24) -> None:
        """Issues a CRL with revoked certificates issued by this CA.

        Only issuing CAs can issue CRLs (keyless CAs don't have private keys).

        Args:
            crl_validity_hours: Hours until the next CRL update (nextUpdate field). Defaults to 24.

        Raises:
            AttributeError: If called on a keyless CA.
        """
        from pki.util.crl import generate_crl_with_revoked_certs  # noqa: PLC0415

        crl = generate_crl_with_revoked_certs(self, crl_validity_hours)

        crl_pem = crl.public_bytes(encoding=serialization.Encoding.PEM).decode()

        CrlModel.create_from_pem(ca=self, crl_pem=crl_pem, set_active=True)

        self.logger.info('CRL generation for CA %s finished.', self.unique_name)

    def issue_crl(self, crl_validity_hours: float = 24) -> bool:
        """Issues a CRL with revoked certificates issued by this CA.

        Args:
            crl_validity_hours: Hours until the next CRL update (nextUpdate field). Defaults to 24.

        Returns:
            bool: True if the CRL was successfully issued, False otherwise.
        """
        self.logger.debug('Generating CRL for CA %s', self.unique_name)
        try:
            with transaction.atomic():
                # Serialize CRL-number allocation and the active-CRL switch per CA.
                locked_ca = type(self).objects.select_for_update().get(pk=self.pk)
                locked_ca._issue_crl(crl_validity_hours=crl_validity_hours)  # noqa: SLF001
            self.logger.info('CRL generation for CA %s finished.', self.unique_name)
        except Exception:
            self.logger.exception('CRL generation for CA %s failed', self.unique_name)
            return False

        return True

    @property
    def signature_suite(self) -> oid.SignatureSuite | None:
        """The signature suite for the CA public key certificate, or None if missing."""
        if self.is_keyless_ca:
            if self.certificate is not None:
                return oid.SignatureSuite.from_certificate(self.certificate.get_certificate_serializer().as_crypto())
            return None
        if self.credential is not None and self.credential.certificate is not None:
            return oid.SignatureSuite.from_certificate(self.credential.get_certificate_serializer().as_crypto())
        return None

    @property
    def signature_suite_display(self) -> str:
        """Return a readable signature suite, or a placeholder when it is unavailable."""
        try:
            return format_signature_suite(self.signature_suite)
        except ValueError:
            return '-'

    @property
    def public_key_info(self) -> oid.PublicKeyInfo | None:
        """The public key info for the CA certificate's public key.

        Returns None if the CA doesn't have a certificate yet (e.g., remote CA pending).
        """
        if self.signature_suite is None:
            return None
        return self.signature_suite.public_key_info

    def get_issued_certificates(self) -> QuerySet[CertificateModel, CertificateModel]:
        """Returns certificates issued by this CA, except its own in case of a self-signed CA.

        Returns:
            QuerySet: Certificates issued by this CA, or empty queryset for RAs/keyless CAs.
        """
        # RAs and keyless CAs don't issue certificates themselves
        if self.is_keyless_ca or self.credential is None:
            return CertificateModel.objects.none()
        if self.credential.certificate is None:
            return CertificateModel.objects.none()
        ca_certificate = self.credential.certificate_or_error

        # do not return self-signed CA certificate
        return CertificateModel.objects.filter(issuer_id=ca_certificate).exclude(pk=ca_certificate.pk)

    # ===== CRL Helper Methods =====

    def import_crl(self, crl_pem: str, *, set_active: bool = True) -> CrlModel:
        """Imports a CRL for this CA.

        Args:
            crl_pem: The CRL in PEM format.
            set_active: If True, this CRL becomes the active one for the CA.

        Returns:
            CrlModel: The created CRL model.

        Raises:
            ValidationError: If the CRL is invalid or doesn't match this CA.
        """
        from pki.models.crl import CrlModel  # noqa: PLC0415

        return CrlModel.create_from_pem(ca=self, crl_pem=crl_pem, set_active=set_active)

    def get_active_crl(self) -> CrlModel | None:
        """Returns the currently active CRL for this CA.

        Returns:
            CrlModel | None: The active CRL or None if no CRL exists.
        """
        from pki.models.crl import CrlModel  # noqa: PLC0415

        return CrlModel.objects.filter(ca=self, is_active=True).order_by('-this_update', '-pk').first()

    def get_latest_crl(self) -> CrlModel | None:
        """Returns the most recent CRL for this CA (by this_update).

        Returns:
            CrlModel | None: The latest CRL or None if no CRL exists.
        """
        from pki.models.crl import CrlModel  # noqa: PLC0415

        return CrlModel.objects.filter(ca=self).order_by('-this_update', '-pk').first()

    def get_crl_as_crypto(self) -> x509.CertificateRevocationList | None:
        """Returns the active CRL as a cryptography CertificateRevocationList object.

        Returns:
            x509.CertificateRevocationList | None: The CRL or None if no active CRL is available.
        """
        active_crl = self.get_active_crl()
        if not active_crl:
            return None
        return active_crl.get_crl_as_crypto()

    def _upsert_crl_schedule(
        self,
        *,
        name: str,
        schedule_type: str,
        next_run: dt.datetime,
        minutes: int | None = None,
        repeats: int = -1,
    ) -> None:
        """Create or replace one named CRL schedule, even on SQLite.

        ``django_q.schedule`` checks for the name and then inserts, which races
        under concurrent revocations. SQLite also ignores ``select_for_update``
        and has no unique constraint on the name, so collapse any duplicates
        once the upsert has finished.
        """
        upsert_schedule(
            name=name,
            func='pki.tasks.generate_crl_for_ca',
            defaults={
                'args': (self.pk,),
                # The scheduler lifts this out of the task keyword arguments.
                'kwargs': {'q_options': {'ack_failure': True, 'timeout': 600}},
                'schedule_type': schedule_type,
                'minutes': minutes,
                'repeats': repeats,
                'next_run': next_run,
            },
        )

    @transaction.atomic
    def schedule_next_crl_generation(self, *, post_revocation_crl: bool = False) -> None:
        """Schedule the next CRL generation task for this CA using Django-Q2.

        Creates a scheduled task in Django-Q2 that will execute at the calculated time.
        The task will automatically trigger CRL generation without manual intervention.
        """
        if not self.crl_cycle_enabled and not post_revocation_crl:
            self.logger.debug('CRL cycle not enabled for CA %s, skipping scheduling', self.unique_name)
            return

        duration = timedelta(seconds=30) if post_revocation_crl else timedelta(hours=self.crl_cycle_interval_hours)
        scheduled_time = timezone.now() + duration

        type(self).objects.select_for_update().get(pk=self.pk)
        base_name = f'crl_gen_{self.pk}'

        if post_revocation_crl:
            # Keep the normal repeating cycle; replace the pending one-shot refresh.
            Schedule.objects.filter(name=f'{base_name}_now').delete()
            self._upsert_crl_schedule(
                name=f'{base_name}_now',
                schedule_type=Schedule.ONCE,
                next_run=scheduled_time,
            )
        else:
            # A repeating schedule survives a crash or timeout; a one-shot chain does not.
            # Match task arguments to replace legacy name-based schedules safely too.
            Schedule.objects.filter(func='pki.tasks.generate_crl_for_ca', args=str((self.pk,))).delete()
            self._upsert_crl_schedule(
                name=base_name,
                schedule_type=Schedule.MINUTES,
                minutes=max(1, round(float(self.crl_cycle_interval_hours) * 60)),
                repeats=-1,
                next_run=scheduled_time,
            )

        self.last_crl_generation_started_at = scheduled_time
        self.save(update_fields=['last_crl_generation_started_at'])
        self.logger.info(
            'Next CRL generation for CA %s scheduled for %s %svia Django-Q2',
            self.unique_name,
            scheduled_time,
            '(auto post-revocation) ' if post_revocation_crl else '',
        )

    # ===== Hierarchy Methods =====

    def get_hierarchy_depth(self) -> int:
        """Returns the depth of this CA in the hierarchy.

        Returns:
            int: The depth (0 for root CA, 1 for intermediate, etc.)
        """
        depth = 0
        current_ca = self
        while current_ca.parent_ca is not None:
            depth += 1
            current_ca = current_ca.parent_ca
        return depth

    def get_root_ca(self) -> CaModel:
        """Returns the root CA in the hierarchy.

        Returns:
            CaModel: The root CA (self if this is already a root CA).
        """
        current_ca = self
        while current_ca.parent_ca is not None:
            current_ca = current_ca.parent_ca
        return current_ca

    def get_all_child_cas(self, *, include_self: bool = False) -> QuerySet[CaModel, CaModel]:
        """Returns all descendant CAs (children, grandchildren, etc.).

        Args:
            include_self: If True, includes this CA in the result.

        Returns:
            QuerySet: All descendant CAs.
        """
        descendants = []
        if include_self:
            descendants.append(self.pk)

        def collect_descendants(ca: CaModel) -> None:
            for child in ca.child_cas.all():
                descendants.append(child.pk)
                collect_descendants(child)

        collect_descendants(self)
        return CaModel.objects.filter(pk__in=descendants)

    def get_hierarchy_path(self) -> list[CaModel]:
        """Returns the path from root CA to this CA.

        Returns:
            list[CaModel]: List of CAs from root to this CA (inclusive).
        """
        path: list[CaModel] = []
        current_ca: CaModel | None = self
        while current_ca is not None:
            path.insert(0, current_ca)
            current_ca = current_ca.parent_ca
        return path

    def is_root_ca(self) -> bool:
        """Returns True if this CA has no parent (is a root CA).

        Returns:
            bool: True if this is a root CA.
        """
        if self.parent_ca is not None:
            return False

        if not self.ca_certificate_model:
            msg = f'Cannot determine if CA {self.unique_name} is a root CA: no certificate model'
            raise ValueError(msg)

        try:
            ca_cert = self.ca_certificate_model.get_certificate_serializer().as_crypto()
        except (AttributeError, ValueError) as err:
            msg = f'Cannot determine if CA {self.unique_name} is a root CA: unable to access certificate'
            raise ValueError(msg) from err

        try:
            ca_cert.verify_directly_issued_by(ca_cert)
        except (InvalidSignature, ValueError):
            # ValueError is raised when the issuer name does not match the subject name.
            return False
        else:
            return True

    def revoke_all_issued_certificates(self, reason: str = RevokedCertificateModel.ReasonCode.UNSPECIFIED) -> None:
        """Revokes all certificates issued by this CA."""
        from pki.services.revocation import revoke_certificates  # noqa: PLC0415

        qs = self.get_issued_certificates()
        revoke_certificates(qs, reason=reason, ca=self, only_unexpired=True)

        self.logger.info('All %i certificates issued by CA %s have been revoked.', qs.count(), self.unique_name)
        self.issue_crl(crl_validity_hours=self.crl_validity_hours)

    def pre_delete(self) -> None:
        """Checks for unexpired certificates issued by this CA and child CAs before deleting it.

        Raises:
            ValidationError: If there are unexpired certificates issued by this CA or if this CA has child CAs.
        """
        self.logger.info('Deleting CA %s', self)

        # Check for child CAs
        if self.child_cas.exists():
            child_names = ', '.join(child.unique_name for child in self.child_cas.all())
            exc_msg = f'Cannot delete the CA {self} because it has child CAs: {child_names}.'
            raise ValidationError(exc_msg)

        # Check for unexpired certificates
        qs = self.get_issued_certificates()
        blocking = qs.filter(models.Q(not_valid_after__gt=timezone.now()) | models.Q(revoked_certificate__isnull=False))
        if blocking.exists():
            exc_msg = f'Cannot delete the CA {self} because it has issued unexpired certificate(s).'
            raise ValidationError(exc_msg)

    def clear_crl_schedules(self) -> None:
        """Remove the repeating and pending one-shot CRL generation schedules."""
        base_name = f'crl_gen_{self.pk}'
        Schedule.objects.filter(models.Q(name=base_name) | models.Q(name=f'{base_name}_now')).delete()
        Schedule.objects.filter(func='pki.tasks.generate_crl_for_ca', args=str((self.pk,))).delete()

    def post_delete(self) -> None:
        """Deletes the underlying credential or certificate after deleting this CA."""
        self.clear_crl_schedules()
        if self.is_keyless_ca:
            self.logger.debug('Deleting certificate of keyless CA %s', self)
            if self.certificate:
                self.certificate.delete()
        elif self.is_issuing_ca:
            self.logger.debug('Deleting credential of issuing CA %s', self)
            if self.credential:
                self.credential.delete()

    @property
    def display_not_valid_after(self) -> dt.datetime | None:
        """Returns the not valid after date for display purposes."""
        if self.credential and self.credential.certificate:
            return self.credential.certificate.not_valid_after
        if self.certificate:
            return self.certificate.not_valid_after
        return None
