# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Module that contains the DomainModel."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.db.models import Q
from django.utils.translation import gettext_lazy as _
from django_stubs_ext.db.models import TypedModelMeta
from trustpoint_core import oid

from pki.util.signature_suite import format_signature_suite
from pki.util.spiffe import validate_trust_domain
from util.field import UniqueNameValidator

if TYPE_CHECKING:
    from typing import Any, ClassVar

from . import CaModel
from .cert_profile import CertificateProfileModel

__all__ = ['DomainAllowedCertificateProfileModel', 'DomainModel']


class DomainModel(models.Model):
    """Domain Model."""

    unique_name = models.CharField(_('Domain Name'), max_length=100, unique=True, validators=[UniqueNameValidator()])

    issuing_ca = models.ForeignKey(
        CaModel,
        on_delete=models.PROTECT,
        blank=False,
        null=True,
        verbose_name=_('Issuing CA'),
        related_name='domains',
    )

    organization = models.ForeignKey(
        'management.OrganizationModel',
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        related_name='domains',
        verbose_name=_('Organization'),
    )

    domain_credential_profile = models.ForeignKey(
        CertificateProfileModel,
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
        verbose_name=_('Domain Credential Profile'),
        related_name='domains_as_credential_profile',
        help_text=_('Certificate profile used for issuing domain credentials. Defaults to "domain_credential".'),
    )

    is_active = models.BooleanField(
        _('Active'),
        default=True,
    )

    spiffe_enabled = models.BooleanField(
        _('SPIFFE issuance'),
        default=False,
        help_text=_('Allow assigned SPIFFE identities to be issued in this domain.'),
    )
    spiffe_bundle_enabled = models.BooleanField(
        _('SPIFFE bundle publication'),
        default=False,
        help_text=_('Publish this domain trust anchors for SPIFFE consumers.'),
    )

    bundle_published_at = models.DateTimeField(null=True, editable=False)
    margo_bundle_sequence = models.PositiveBigIntegerField(default=0, editable=False)
    margo_bundle_digest = models.CharField(max_length=64, default='', editable=False)

    created_at = models.DateTimeField(verbose_name=_('Created'), auto_now_add=True)
    updated_at = models.DateTimeField(verbose_name=_('Updated'), auto_now=True)

    def __repr__(self) -> str:
        """Machine-readable representation of the Domain model instance.

        Returns:
            str:
                Machine-readable representation of the Domain model model instance.
        """
        return f'DomainModel(unique_name={self.unique_name})'

    def __str__(self) -> str:
        """Human-readable representation of the Domain model instance.

        Returns:
            str:
                Human-readable representation of the Domain model model instance.
        """
        return self.unique_name

    def save(self, **kwargs: Any) -> None:
        """Save the Domain model and add default certificate profiles."""
        self.clean()
        fields = kwargs.get('update_fields')
        if (
            fields is None or {'is_active', 'spiffe_bundle_enabled'}.intersection(fields)
        ) and not self.bundle_available:
            self.bundle_published_at = None
            if fields is not None:
                kwargs['update_fields'] = {*fields, 'bundle_published_at'}
        is_new_instance = not self.pk
        super().save(**kwargs)
        if is_new_instance:
            self._add_default_profiles()
        self._ensure_domain_credential_profile_allowed()

    @property
    def bundle_available(self) -> bool:
        """Return whether this domain has an active public trust bundle endpoint."""
        return self.is_active and (self.spiffe_bundle_enabled or self.unique_name in settings.TRUSTPOINT_MARGO_DOMAINS)

    def get_domain_credential_profile(self) -> CertificateProfileModel:
        """Get the certificate profile used for domain credentials."""
        if self.domain_credential_profile is not None:
            return self.domain_credential_profile
        try:
            return CertificateProfileModel.objects.get(unique_name='domain_credential')
        except CertificateProfileModel.DoesNotExist:
            err_msg = (
                f'Domain {self.unique_name} has no domain credential profile configured '
                f'and the default "domain_credential" profile does not exist.'
            )
            raise ValueError(err_msg) from None

    def get_domain_credential_profile_name(self) -> str:
        """Get the unique_name of the domain credential profile."""
        if self.domain_credential_profile is not None:
            return self.domain_credential_profile.unique_name
        return 'domain_credential'

    def _ensure_domain_credential_profile_allowed(self) -> None:
        """Ensure the domain credential profile is in the allowed certificate profiles."""
        if self.domain_credential_profile is None:
            return
        DomainAllowedCertificateProfileModel.objects.get_or_create(
            domain=self,
            certificate_profile=self.domain_credential_profile,
        )

    @property
    def signature_suite(self) -> oid.SignatureSuite | None:
        """Get the signature suite for the domain (based on its Issuing CA).

        Returns None if the issuing CA doesn't have a certificate yet.
        """
        issuing_ca = self.get_issuing_ca_or_value_error()
        if issuing_ca.credential and not issuing_ca.credential.certificate:
            return None
        cert = issuing_ca.get_certificate()
        if not cert:
            return None
        try:
            return oid.SignatureSuite.from_certificate(cert)
        except ValueError:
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
        """Get the public key info for the domain (based on its Issuing CA).

        Returns None if the issuing CA doesn't have a certificate yet.
        """
        if self.signature_suite is None:
            return None
        return self.signature_suite.public_key_info

    def clean(self) -> None:
        """Validate that the issuing CA can serve endpoint certificates."""
        if self.issuing_ca and self.issuing_ca.ca_type == CaModel.CaTypeChoice.AUTOGEN_ROOT:
            exc_msg = 'The issuing CA associated with the domain cannot be an auto-generated root CA.'
            raise ValidationError(exc_msg)
        if self.issuing_ca and not self.issuing_ca.can_issue_endpoint_certificates:
            exc_msg = 'Management CAs cannot issue certificates for endpoint domains.'
            raise ValidationError(exc_msg)
        if (
            self.domain_credential_profile is not None
            and self.domain_credential_profile.credential_type != CertificateProfileModel.ProfileCredentialType.DOMAIN
        ):
            exc_msg = 'The domain credential profile must be a domain credential profile.'
            raise ValidationError(exc_msg)
        if self.spiffe_enabled or self.spiffe_bundle_enabled:
            try:
                validate_trust_domain(self.unique_name)
            except ValueError as exc:
                raise ValidationError({'unique_name': str(exc)}) from exc
        if self.pk:
            previous = (
                DomainModel.objects.filter(pk=self.pk)
                .values('unique_name', 'spiffe_enabled', 'spiffe_bundle_enabled')
                .first()
            )
            if previous and previous['unique_name'] != self.unique_name:
                from pki.models.spiffe import SpiffeIdentityAssignmentModel  # noqa: PLC0415

                has_assignments = SpiffeIdentityAssignmentModel.objects.filter(
                    trust_domain=previous['unique_name']
                ).exists()
                if (
                    previous['spiffe_enabled']
                    or previous['spiffe_bundle_enabled']
                    or self.spiffe_enabled
                    or self.spiffe_bundle_enabled
                    or has_assignments
                ):
                    raise ValidationError(
                        {'unique_name': 'Changing an active trust domain requires an explicit identity migration.'}
                    )

    def get_issuing_ca_or_value_error(self) -> CaModel:
        """Gets the corresponding Issuing CA.

        Returns:
            The corresponding Issuing CA.

        Raises:
            ValueError: If no Issuing CA is set.
        """
        if not self.issuing_ca:
            err_msg = f'Domain {self.unique_name} does not have a corresponding Issuing CA configured.'
            raise ValueError(err_msg)
        return self.issuing_ca

    def get_allowed_cert_profiles(
        self, credential_type: CertificateProfileModel.ProfileCredentialType | None = None
    ) -> models.QuerySet[DomainAllowedCertificateProfileModel]:
        """Gets the allowed certificate profiles for this domain.

        Args:
            credential_type: Optional filter for the certificate profile type.

        Returns:
            QuerySet of allowed DomainAllowedCertificateProfileModel instances.
        """
        queryset = self.certificate_profiles.select_related('certificate_profile').all()
        if credential_type is not None:
            queryset = queryset.filter(certificate_profile__credential_type=credential_type)
        return queryset

    def get_allowed_cert_profile_names(self) -> set[str]:
        """Gets the set of allowed certificate profile names for this domain.

        Returns:
            Set of allowed certificate profile names.
        """
        allowed_profiles = self.certificate_profiles.all()
        allowed_profile_names = {profile.certificate_profile.unique_name for profile in allowed_profiles}
        allowed_profile_names.update(profile.alias for profile in allowed_profiles if profile.alias)
        return allowed_profile_names

    def get_allowed_cert_profile(self, cert_profile_str: str) -> CertificateProfileModel:
        """Gets the requested certificate profile if it is allowed for this domain. Else, raises a ValueError.

        Args:
            cert_profile_str: The name of the certificate profile to check.

        Returns:
            The requested CertificateProfileModel (if allowed).
        """
        relation = self.certificate_profiles.select_related('certificate_profile')
        match = relation.filter(certificate_profile__unique_name=cert_profile_str).first()
        if match is None:
            match = relation.filter(alias=cert_profile_str).first()
        if match is None:
            err_msg = f'Certificate profile "{cert_profile_str}" does not exist or not allowed in domain.'
            raise ValueError(err_msg)
        return match.certificate_profile

    def set_allowed_cert_profiles(self, allowed_profile_data: dict[str, str]) -> set[tuple[str, str]]:
        """Sets the certificate profiles allowed in the domain.

        Args:
            allowed_profile_data: Dict where key is allowed certificate profile ID (str) and value is optional alias

        Returns:
            Set of rejected aliases due to duplication in the form of (alias, profile unique name)
        """
        if self.domain_credential_profile is not None:
            dc_id_str = str(self.domain_credential_profile.id)
            if dc_id_str not in allowed_profile_data:
                allowed_profile_data[dc_id_str] = ''

        profiles = [
            profile for profile in CertificateProfileModel.objects.all() if str(profile.pk) in allowed_profile_data
        ]
        reserved_names = {profile.unique_name for profile in profiles}
        existing_aliases = set()
        rejected_aliases = set()
        with transaction.atomic():
            self.certificate_profiles.all().delete()
            for profile in profiles:
                id_str = str(profile.id)
                is_allowed = id_str in allowed_profile_data
                alias_value = allowed_profile_data.get(id_str, '')
                if not is_allowed:
                    continue

                if alias_value:
                    if alias_value in existing_aliases or (
                        alias_value in reserved_names and alias_value != profile.unique_name
                    ):
                        rejected_aliases.add((alias_value, profile.unique_name))
                        alias_value = ''
                    else:
                        existing_aliases.add(alias_value)

                # Create new relation
                DomainAllowedCertificateProfileModel.objects.create(
                    domain=self, certificate_profile=profile, alias=alias_value
                )

        return rejected_aliases

    def _add_default_profiles(self) -> None:
        """Adds default certificate profiles to the domain as allowed."""
        default_profiles = CertificateProfileModel.objects.filter(is_default=True)
        for profile in default_profiles:
            DomainAllowedCertificateProfileModel.objects.get_or_create(
                domain=self,
                certificate_profile=profile,
            )


class DomainAllowedCertificateProfileModel(models.Model):
    """Model representing allowed certificate profiles for a domain."""

    domain = models.ForeignKey(DomainModel, on_delete=models.CASCADE, related_name='certificate_profiles')
    certificate_profile = models.ForeignKey(CertificateProfileModel, on_delete=models.CASCADE, related_name='domains')
    # Domain-specific alias for the certificate profile name
    MAX_ALIAS_LENGTH = 255
    alias = models.CharField(max_length=MAX_ALIAS_LENGTH, default='')

    class Meta(TypedModelMeta):
        """Meta information."""

        constraints: ClassVar = [
            # allow duplicate empty aliases
            models.UniqueConstraint(
                fields=['domain', 'alias'],
                name='unique_domain_alias_when_not_empty',
                condition=~Q(alias=''),
            ),
            models.UniqueConstraint(fields=['domain', 'certificate_profile'], name='unique_domain_certificate_profile'),
        ]

    def __str__(self) -> str:
        """String representation of the DomainAllowedCertificateProfileModel."""
        name_str = f'{self.domain.unique_name} - {self.certificate_profile.unique_name}'
        if self.alias:
            name_str += f' (alias: {self.alias})'
        return name_str

    @staticmethod
    def get_list_of_display_names(
        allowed_profiles: list[DomainAllowedCertificateProfileModel],
    ) -> list[tuple[int, str, str]]:
        """Get display names for the allowed certificate profiles, ensuring uniqueness.

        Returns a list of tuples containing (profile_id, display_name, unique_name). If multiple profiles share the same
        display name, the unique name will be appended to the display name for disambiguation.
        """
        display_names = [
            profile.certificate_profile.display_name
            for profile in allowed_profiles
            if profile.certificate_profile.display_name
        ]
        display_name_counts = Counter(display_names)
        profile_list = []

        for profile in allowed_profiles:
            name = profile.alias or profile.certificate_profile.unique_name
            display_name = profile.certificate_profile.display_name

            if display_name and display_name_counts.get(display_name, 0) > 1:
                title = f'{display_name} - {profile.certificate_profile.unique_name}'
            else:
                title = display_name or name

            profile_list.append((profile.certificate_profile.id, title, name))

        return profile_list
