# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""This modules contains all models specific to the device abstractions."""

from __future__ import annotations

import datetime as dt
import secrets
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, ClassVar

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models, transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.translation import gettext_lazy as _
from django_q.models import Schedule
from django_stubs_ext.db.models import TypedModelMeta

from devices.utils import parse_opc_server_url
from onboarding.models import (
    AbstractPkiProtocolModel,
    NoOnboardingConfigModel,
    NoOnboardingPkiProtocol,
    OnboardingConfigModel,
    OnboardingPkiProtocol,
    OnboardingProtocol,
    OnboardingStatus,
)
from pki.models.ca import CaModel
from pki.models.domain import DomainModel
from pki.models.issued_credential import IssuedCredentialModel
from pki.models.truststore import TruststoreModel
from util.db import CustomDeleteActionModel
from util.encrypted_fields import EncryptedCharField
from util.scheduling import upsert_schedule

if TYPE_CHECKING:
    from typing import Any


__all__ = [
    'AbstractPkiProtocolModel',
    'DeviceModel',
    'NoOnboardingConfigModel',
    'NoOnboardingPkiProtocol',
    'OnboardingConfigModel',
    'OnboardingPkiProtocol',
    'OnboardingProtocol',
    'OnboardingStatus',
    'OpcUaGdsPushConfig',
    'RemoteDeviceCredentialDownloadModel',
]


class DeviceModel(CustomDeleteActionModel):
    """The DeviceModel."""

    common_name = models.CharField(_('Device'), max_length=100, default='', unique=True)
    serial_number = models.CharField(_('Serial-Number'), max_length=100, default='', blank=True, null=False)
    rfc_4122_uuid = models.UUIDField(
        _('Device UUID'),
        default=uuid.uuid4,
        unique=True,
        editable=False,
        help_text=_(
            'RFC 4122 version 4 UUID uniquely identifying this device. '
            'Auto-generated on device creation and immutable thereafter.'
        ),
    )
    ip_address = models.GenericIPAddressField(_('IP Address'), protocol='both', unpack_ipv4=True, null=True, blank=True)
    domain = models.ForeignKey(
        DomainModel, verbose_name=_('Domain'), related_name='devices', blank=True, null=True, on_delete=models.PROTECT
    )

    onboarding_config = models.ForeignKey(
        OnboardingConfigModel,
        verbose_name=_('Onboarding Config'),
        related_name='device',
        blank=True,
        null=True,
        on_delete=models.PROTECT,
    )
    no_onboarding_config = models.ForeignKey(
        NoOnboardingConfigModel,
        verbose_name=_('No Onboarding Config'),
        related_name='device',
        blank=True,
        null=True,
        on_delete=models.PROTECT,
    )

    class DeviceType(models.IntegerChoices):
        """Enum for device type."""

        GENERIC_DEVICE = 0, _('Generic Device')
        OPC_UA_GDS_PUSH = 2, _('OPC UA GDS Push')
        AGENT_ONE_TO_ONE = 3, _('Agent (1-to-1)')

    device_type = models.IntegerField(
        choices=DeviceType,
        verbose_name=_('Device Type'),
        default=DeviceType.GENERIC_DEVICE,
    )

    created_at = models.DateTimeField(verbose_name=_('Created'), auto_now_add=True)

    @property
    def can_assert_cmp_ra_verified(self) -> bool:
        """Allow devices linked through their domain to a remote CMP RA."""
        issuing_ca = self.domain.issuing_ca if self.domain is not None else None
        return issuing_ca is not None and issuing_ca.ca_type == CaModel.CaTypeChoice.REMOTE_CMP_RA

    def __str__(self) -> str:
        """Returns a human-readable string representation."""
        return f'DeviceModel(common_name={self.common_name})'

    def pre_delete(self) -> None:
        """Delete all issued credentials for this device before deleting the device itself."""
        self.issued_credentials.all().delete()

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Save the device and disable SPIFFE assignments when its domain changes."""
        fields = kwargs.get('update_fields')
        if self._state.adding or (fields is not None and {'domain', 'domain_id'}.isdisjoint(fields)):
            super().save(*args, **kwargs)
            return
        with transaction.atomic():
            previous_domain_id = (
                DeviceModel.objects.select_for_update().values_list('domain_id', flat=True).get(pk=self.pk)
            )
            super().save(*args, **kwargs)
            if previous_domain_id != self.domain_id:
                for assignment in self.spiffe_assignments.select_for_update().filter(enabled=True):
                    assignment.enabled = False
                    assignment.save(update_fields=['enabled', 'updated_at'])

    @property
    def est_username(self) -> str:
        """Gets the EST username."""
        return self.common_name

    @property
    def rfc_4122_uuid_str(self) -> str:
        """Get the lowercase hyphenated RFC 4122 version 4 UUID string.

        The returned value conforms to the following requirements:
        - Lowercase hex with hyphens
        - Not predictable or sequential
        - Remains unchanged when the device is rebound to new hardware

        Returns:
            The UUID as a lowercase hyphenated string (e.g. '550e8400-e29b-41d4-a716-446655440000').
        """
        return str(self.rfc_4122_uuid)

    def _validate_opc_ua_gds_push(self, error_messages: dict[str, str]) -> None:
        """Validate OPC UA GDS Push-specific constraints.

        :param error_messages: Mutable dict to collect field-level error strings.
        """
        if not self.onboarding_config:
            error_messages['device_type'] = 'OPC UA GDS Push devices must use onboarding configuration.'
        elif self.onboarding_config.onboarding_protocol != OnboardingProtocol.OPC_GDS_PUSH:
            error_messages['device_type'] = 'OPC UA GDS Push devices must use OPC_GDS_PUSH onboarding protocol.'

        config = getattr(self, 'opc_ua_gds_push_config', None)
        has_server_url = bool(getattr(config, 'opc_server_url', ''))
        if not self.ip_address and not has_server_url:
            error_messages['ip_address'] = 'OPC UA GDS Push devices must have an IP address or OPC Server URL.'

        if self.pk and hasattr(self, 'opc_ua_gds_push_config'):
            try:
                self.opc_ua_gds_push_config.full_clean()
            except ValidationError as exc:
                error_messages.update({name: ' '.join(messages) for name, messages in exc.message_dict.items()})

    _AGENT_EST_PROTOCOLS = frozenset(
        {
            OnboardingProtocol.REST_USERNAME_PASSWORD,
        }
    )

    def _validate_agent_device(self, error_messages: dict[str, str]) -> None:
        """Validate agent device type constraints."""
        if not self.onboarding_config:
            error_messages['device_type'] = 'Agent devices must use onboarding configuration.'
        else:
            protocol = OnboardingProtocol(self.onboarding_config.onboarding_protocol)
            if protocol not in self._AGENT_EST_PROTOCOLS:
                error_messages['onboarding_config'] = (
                    'Agent devices must use REST - Username & Password as onboarding protocol.'
                )
            if self.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.CMP):
                error_messages['onboarding_config'] = 'Agent devices must only have REST enabled as PKI protocol.'
        if self.no_onboarding_config:
            error_messages['no_onboarding_config'] = 'Agent devices cannot use no-onboarding configuration.'

    def clean(self) -> None:
        """Validation before saving the model."""
        error_messages: dict[str, str] = {}

        if not (self.onboarding_config or self.no_onboarding_config):
            error_messages['onboarding_config'] = 'Either onboarding or no-onboarding has to be configured.'

        if self.onboarding_config and self.no_onboarding_config:
            error_messages['onboarding_config'] = 'Only one of onboarding or no-onboarding can be configured.'

        if self.device_type == DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
            self._validate_opc_ua_gds_push(error_messages)

        if self.device_type == DeviceModel.DeviceType.AGENT_ONE_TO_ONE:
            self._validate_agent_device(error_messages)

        if error_messages:
            raise ValidationError(error_messages)


class OpcUaGdsPushConfig(models.Model):
    """Connection, trust, and renewal settings belonging to one GDS Push device."""

    class TrustListMode(models.TextChoices):
        """How Trustpoint reconciles the targeted application TrustLists."""

        MANAGED = 'managed', _('Managed (preserve external entries)')
        AUTHORITATIVE = 'authoritative', _('Authoritative (replace targeted lists)')

    device = models.OneToOneField(
        DeviceModel,
        on_delete=models.CASCADE,
        related_name='opc_ua_gds_push_config',
    )
    opc_server_port = models.PositiveIntegerField(
        _('OPC Server Port'),
        default=4840,
        validators=[MinValueValidator(1), MaxValueValidator(65535)],
    )
    opc_server_url = models.CharField(
        _('OPC Server URL'),
        max_length=255,
        blank=True,
        default='',
        help_text=_('Optional full endpoint URL (opc.tcp://host:port/path). Overrides the IP address and port.'),
    )
    opc_user = models.CharField(_('OPC User'), max_length=128, blank=True, default='')
    opc_password = EncryptedCharField(_('OPC Password'), max_length=128, blank=True, default='')
    opc_trust_store = models.ForeignKey(
        TruststoreModel,
        verbose_name=_('OPC Server Truststore'),
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='opc_ua_gds_push_configs',
    )
    opc_gds_push_server_validation = models.CharField(
        _('Server Certificate Validation'),
        max_length=16,
        choices=[
            ('pinned', _('Pinned leaf certificate (truststore order 0)')),
            ('ca', _('CA chain validation (truststore CA certificates)')),
        ],
        default='pinned',
        help_text=_(
            'Pinned validation requires the exact server certificate at truststore order 0. '
            'CA validation reads the current server certificate and accepts it when it chains '
            'to a CA in the truststore, which allows certificate rotation.'
        ),
    )
    opc_gds_push_max_trustlist_entries = models.PositiveIntegerField(
        _('Maximum Trust-List Entries'),
        default=0,
        help_text=_(
            'Maximum number of unique certificates and CRLs in a pushed trust list. '
            '0 means no limit. Set this for devices with fixed trust-list capacity.'
        ),
    )
    opc_gds_push_max_trustlist_element_size = models.PositiveIntegerField(
        _('Maximum Trust-List Element Size (bytes)'),
        default=0,
        help_text=_('Maximum size of one DER-encoded certificate or CRL in a pushed trust list. 0 means no limit.'),
    )
    opc_gds_push_require_crls = models.BooleanField(
        _('Require CRLs in Pushed Trust Lists'),
        default=True,
        help_text=_('Reject a trust-list update when a CA in the chain has no CRL.'),
    )

    opc_gds_push_enable_periodic_update = models.BooleanField(
        _('Enable Periodic Certificate and Trustlist Update'),
        default=False,
        blank=True,
        null=False,
        help_text=_(
            'When enabled, the server certificate and trustlist will be automatically '
            'renewed at the specified interval.'
        ),
    )
    opc_gds_push_renewal_interval = models.PositiveIntegerField(
        _('Renewal Interval (hours)'),
        default=168,
        blank=True,
        null=False,
        help_text=_('Number of hours between each automatic server certificate and trustlist renewal. Minimum 1 hour.'),
    )
    opc_gds_push_renewal_threshold_days = models.PositiveIntegerField(
        _('Certificate Renewal Threshold (days)'),
        default=30,
        help_text=_(
            'Only replace the server certificate in the periodic task when it expires within this many days. '
            'The trust list is still refreshed each cycle.'
        ),
    )
    opc_gds_push_last_update_scheduled_at = models.DateTimeField(
        _('Last Periodic Update Scheduled At'),
        null=True,
        blank=True,
        help_text=_('Timestamp of the most recent scheduled periodic server certificate and trustlist update.'),
    )
    opc_gds_push_regenerate_server_key = models.BooleanField(
        _('Generate New Server Key on Renewal'),
        default=False,
        help_text=_(
            'Generate a new private key on the server for each certificate renewal. '
            'Disabled by default so secure elements and non-exportable keys are reused.'
        ),
    )

    opc_gds_push_enable_domain_credential_renewal = models.BooleanField(
        _('Enable Periodic Domain Credential Renewal'),
        default=False,
        blank=True,
        help_text=_('Automatically replace the GDS Push domain credential and revoke its predecessor.'),
    )
    opc_gds_push_domain_credential_renewal_interval = models.PositiveIntegerField(
        _('Domain Credential Renewal Interval (hours)'),
        default=168,
        help_text=_('Number of hours between automatic domain credential renewals. Minimum 1 hour.'),
    )
    opc_gds_push_domain_credential_next_renewal_at = models.DateTimeField(
        _('Next Domain Credential Renewal'),
        null=True,
        blank=True,
    )
    opc_gds_push_certificate_inventory = models.JSONField(
        _('Last Certificate Inventory'),
        default=dict,
        blank=True,
        help_text=_('Certificate groups, trust lists and rejected certificates read from the device.'),
    )
    opc_gds_push_certificate_inventory_updated_at = models.DateTimeField(
        _('Certificate Inventory Updated At'),
        null=True,
        blank=True,
    )
    opc_gds_push_trustlist_mode = models.CharField(
        _('Trust-List Management Mode'),
        max_length=16,
        choices=TrustListMode.choices,
        default=TrustListMode.MANAGED,
        help_text=_(
            'Managed preserves entries Trustpoint does not own and prunes only its own obsolete entries. '
            'Authoritative replaces the targeted TrustLists with the configured desired state.'
        ),
    )
    opc_gds_push_additional_trust_store = models.ForeignKey(
        TruststoreModel,
        verbose_name=_('Additional Trust Material'),
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='opc_ua_gds_push_additional_configs',
        help_text=_('Optional certificates added to the desired TrustList in both management modes.'),
    )
    opc_gds_push_managed_trustlist_state = models.JSONField(
        _('Managed Trust-List State'),
        default=dict,
        blank=True,
        help_text=_(
            'Per certificate group SHA-256 fingerprints of Trustpoint-managed certificates and CRLs '
            'that were successfully deployed.'
        ),
    )
    opc_gds_push_certificate_groups = models.JSONField(
        _('Discovered Certificate Groups'),
        default=list,
        blank=True,
        help_text=_('Certificate groups and certificate types last discovered from the OPC UA server.'),
    )
    opc_gds_push_group_profile_overrides = models.JSONField(
        _('Group Certificate Profile Overrides'),
        default=dict,
        blank=True,
        help_text=_('Optional default certificate profile per certificate group.'),
    )
    opc_gds_push_https_endpoint_url = models.CharField(
        _('HTTPS Endpoint URL'),
        max_length=255,
        blank=True,
        default='',
        help_text=_('Optional HTTPS URL used to verify an activated HTTPS server certificate.'),
    )

    def __str__(self) -> str:
        """Identify the device owning this configuration."""
        return f'OpcUaGdsPushConfig(device={self.device_id})'

    def clean(self) -> None:  # noqa: C901
        """Validate the device type, truststore usage, and renewal intervals."""
        errors: dict[str, str] = {}
        if self.device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
            errors['device'] = 'GDS Push configuration requires an OPC UA GDS Push device.'
        if self.opc_server_url:
            try:
                parse_opc_server_url(self.opc_server_url)
            except ValidationError as exc:
                errors['opc_server_url'] = ' '.join(exc.messages)
        if self.opc_gds_push_renewal_interval < 1:
            errors['opc_gds_push_renewal_interval'] = 'Renewal interval must be at least 1 hour.'
        if self.opc_gds_push_domain_credential_renewal_interval < 1:
            errors['opc_gds_push_domain_credential_renewal_interval'] = 'Renewal interval must be at least 1 hour.'
        if self.opc_password and not self.opc_user:
            errors['opc_password'] = 'An OPC password requires an OPC user.'  # noqa: S105
        if (
            self.opc_trust_store
            and self.opc_trust_store.intended_usage != TruststoreModel.IntendedUsage.OPC_UA_GDS_PUSH
        ):
            errors['opc_trust_store'] = 'Truststore must be intended for OPC UA GDS Push.'
        if (
            self.opc_trust_store_id
            and type(self).objects.filter(opc_trust_store_id=self.opc_trust_store_id).exclude(pk=self.pk).exists()
        ):
            errors['opc_trust_store'] = 'This truststore is already associated with another OPC UA GDS Push device.'
        if self.opc_gds_push_additional_trust_store_id and (
            self.opc_gds_push_additional_trust_store_id == self.opc_trust_store_id
        ):
            errors['opc_gds_push_additional_trust_store'] = (
                'Additional trust material must use a different truststore than server authentication.'
            )
        if (
            self.opc_gds_push_additional_trust_store_id
            and self.opc_gds_push_additional_trust_store is not None
            and self.opc_gds_push_additional_trust_store.intended_usage != TruststoreModel.IntendedUsage.OPC_UA_GDS_PUSH
        ):
            errors['opc_gds_push_additional_trust_store'] = (
                'Additional trust material must be an OPC UA GDS Push truststore.'
            )
        if errors:
            raise ValidationError(errors)

    @transaction.atomic
    def schedule_next_gds_push_update(self, *, retry_delay: timedelta | None = None) -> None:
        """Replace the device's pending update, removing legacy timestamp-named schedules."""
        self.refresh_from_db(from_queryset=type(self).objects.select_for_update())
        task_name = f'gds_push_update_{self.device_id}'
        Schedule.objects.filter(models.Q(name=task_name) | models.Q(name__startswith=f'{task_name}_')).delete()
        scheduled_time = None
        if (
            self.opc_gds_push_enable_periodic_update
            and self.device.device_type == DeviceModel.DeviceType.OPC_UA_GDS_PUSH
        ):
            scheduled_time = timezone.now() + (retry_delay or timedelta(hours=self.opc_gds_push_renewal_interval))
            upsert_schedule(
                name=task_name,
                func='devices.tasks.perform_gds_push_update',
                defaults={
                    'args': (self.device_id,),
                    'schedule_type': 'O',
                    'next_run': scheduled_time,
                    'kwargs': {'q_options': {'timeout': settings.GDS_PUSH_TASK_TIMEOUT_SECONDS}},
                },
            )
        self.opc_gds_push_last_update_scheduled_at = scheduled_time
        type(self).objects.filter(pk=self.pk).update(opc_gds_push_last_update_scheduled_at=scheduled_time)

    @transaction.atomic
    def schedule_next_gds_push_domain_credential_renewal(
        self,
        *,
        retry_delay: timedelta | None = None,
    ) -> None:
        """Replace the domain credential's pending one-off task, or cancel it when disabled."""
        self.refresh_from_db(from_queryset=type(self).objects.select_for_update())
        task_name = f'gds_push_domain_credential_renewal_{self.device_id}'
        Schedule.objects.filter(name=task_name).delete()
        next_run = None
        if (
            self.opc_gds_push_enable_domain_credential_renewal
            and self.device.device_type == DeviceModel.DeviceType.OPC_UA_GDS_PUSH
        ):
            delay = retry_delay or timedelta(hours=self.opc_gds_push_domain_credential_renewal_interval)
            next_run = timezone.now() + delay
            upsert_schedule(
                name=task_name,
                func='devices.tasks.perform_gds_push_domain_credential_renewal',
                defaults={
                    'args': (self.device_id,),
                    'schedule_type': 'O',
                    'next_run': next_run,
                    'kwargs': {'q_options': {'timeout': settings.GDS_PUSH_TASK_TIMEOUT_SECONDS}},
                },
            )
        self.opc_gds_push_domain_credential_next_renewal_at = next_run
        type(self).objects.filter(pk=self.pk).update(opc_gds_push_domain_credential_next_renewal_at=next_run)


class GdsPushCertificateMapping(models.Model):
    """Map one Application Credential to one OPC UA certificate slot."""

    class DeploymentStatus(models.TextChoices):
        """Deployment state of the mapped certificate."""

        UNKNOWN = 'unknown', _('Unknown')
        PENDING = 'pending', _('Pending activation')
        DEPLOYED = 'deployed', _('Deployed and verified')
        UNVERIFIED = 'unverified', _('Applied but not verified')
        FAILED = 'failed', _('Failed')

    device = models.ForeignKey(
        DeviceModel,
        on_delete=models.CASCADE,
        related_name='gds_push_certificate_mappings',
    )
    issued_credential = models.OneToOneField(
        'pki.IssuedCredentialModel',
        on_delete=models.CASCADE,
        related_name='gds_push_certificate_mapping',
    )
    last_issued_credential = models.ForeignKey(
        'pki.IssuedCredentialModel',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='+',
        help_text=_('Most recent Application Credential created by a mapped GDS Push renewal.'),
    )
    certificate_group_id = models.CharField(_('Certificate Group NodeId'), max_length=255)
    certificate_group_name = models.CharField(_('Certificate Group'), max_length=255, default='')
    certificate_type_id = models.CharField(_('Certificate Type NodeId'), max_length=255)
    certificate_type_name = models.CharField(_('Certificate Type'), max_length=255, blank=True, default='')
    profile_override = models.ForeignKey(
        'pki.CertificateProfileModel',
        verbose_name=_('Certificate Profile Override'),
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='+',
    )
    enabled = models.BooleanField(_('Enabled'), default=True)
    deployment_status = models.CharField(
        _('Deployment Status'),
        max_length=16,
        choices=DeploymentStatus.choices,
        default=DeploymentStatus.UNKNOWN,
    )
    last_message = models.TextField(_('Last Message'), blank=True, default='')
    last_certificate_fingerprint = models.CharField(
        _('Last Certificate SHA-256'), max_length=64, blank=True, default=''
    )
    last_deployed_at = models.DateTimeField(_('Last Deployed'), null=True, blank=True)
    last_verified_at = models.DateTimeField(_('Last Verified'), null=True, blank=True)

    class Meta(TypedModelMeta):
        """Meta class configuration."""

        constraints: ClassVar = [
            models.UniqueConstraint(
                fields=['device', 'certificate_group_id', 'certificate_type_id'],
                name='unique_gds_push_certificate_slot_mapping',
            ),
        ]

    def __str__(self) -> str:
        """Identify the mapping by its certificate slot."""
        return f'GdsPushCertificateMapping({self.certificate_group_name}:{self.certificate_type_name})'

    def _validate_slot(self) -> None:
        """Reject undiscovered slots and the managed server-certificate slot when discovery data exists."""
        if self.device_id is None or not self.certificate_group_id or not self.certificate_type_id:
            return
        config = getattr(self.device, 'opc_ua_gds_push_config', None)
        groups = getattr(config, 'opc_gds_push_certificate_groups', []) or []
        if not groups:
            return
        group = next(
            (item for item in groups if str(item.get('node_id')) == str(self.certificate_group_id)),
            None,
        )
        cert_type = next(
            (
                item
                for item in (group or {}).get('certificate_types', [])
                if str(item.get('id')) == str(self.certificate_type_id)
            ),
            None,
        )
        if group is None or cert_type is None:
            raise ValidationError(_('The selected certificate group or type is not available.'))
        if group.get('is_application') and str(group.get('managed_type_id', '')) == str(self.certificate_type_id):
            raise ValidationError(_('The management certificate slot is handled by the existing GDS Push workflow.'))

    def clean(self) -> None:
        """Validate device type, slot selection, credential ownership and profile selection."""
        if self.device_id is not None and self.device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
            raise ValidationError(_('Only OPC UA GDS Push devices can hold certificate slot mappings.'))
        self._validate_slot()
        if self.issued_credential_id is not None:
            if self.issued_credential.device_id != self.device_id:
                raise ValidationError(_('The Application Credential belongs to another device.'))
            if (
                self.issued_credential.issued_credential_type
                != self.issued_credential.IssuedCredentialType.APPLICATION_CREDENTIAL
            ):
                raise ValidationError(_('Only Application Credentials can be mapped to GDS Push slots.'))
        if self.profile_override_id is not None and self.device.domain_id is not None:
            profile = self.profile_override
            domain = self.device.domain
            if profile is not None and domain is not None:
                allowed = domain.get_allowed_cert_profile_names()
                if profile.unique_name not in allowed:
                    raise ValidationError(_('The selected profile is not enabled for the device domain.'))


class GdsPushOperationLock(models.Model):
    """Database-backed per-device GDS Push operation lock shared by worker processes."""

    device = models.OneToOneField(
        DeviceModel,
        on_delete=models.CASCADE,
        primary_key=True,
        related_name='gds_push_operation_lock',
    )
    acquired_at = models.DateTimeField()
    expires_at = models.DateTimeField()

    def __str__(self) -> str:
        """Identify the locked device."""
        return f'GdsPushOperationLock(device={self.device_id})'


class RemoteDeviceCredentialDownloadModel(models.Model):
    """Model to associate a credential model with an OTP and token for unauthenticated remoted download."""

    OTP_VALIDITY = dt.timedelta(minutes=30)
    TOKEN_VALIDITY = dt.timedelta(minutes=3)

    issued_credential_model = models.OneToOneField(IssuedCredentialModel, on_delete=models.CASCADE)
    otp = models.CharField(_('OTP'), max_length=32, default='')
    otp_created_at = models.DateTimeField(_('OTP Created'), null=True)
    device = models.ForeignKey('devices.DeviceModel', on_delete=models.CASCADE)
    attempts = models.IntegerField(_('Attempts'), default=0)
    download_token = models.CharField(_('Download Token'), max_length=64, default='')
    token_created_at = models.DateTimeField(_('Token Created'), null=True)

    class Meta(TypedModelMeta):
        """Meta class configuration."""

    def __str__(self) -> str:
        """Return a string representation of the model."""
        return f'RemoteDeviceCredentialDownloadModel(credential={self.issued_credential_model.id})'

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Generates a new random OTP on initial save of the model."""
        if not self.otp:
            self.otp = secrets.token_urlsafe(8)
            self.otp_created_at = timezone.now()
        super().save(*args, **kwargs)

    def rotate_otp(self) -> None:
        """Replace the OTP with a fresh one, invalidating outstanding guesses."""
        self.otp = secrets.token_urlsafe(8)
        self.otp_created_at = timezone.now()
        self.attempts = 0
        self.save(update_fields=['otp', 'otp_created_at', 'attempts'])

    @staticmethod
    def download_token_session_key(credential_id: int) -> str:
        """Return the session key that carries a browser download token out of the URL."""
        return f'browser_download_token_{credential_id}'

    def otp_is_expired(self) -> bool:
        """Return whether the OTP is missing or consumed."""
        if not self.otp or self.otp == '-':
            return True
        if self.otp_created_at is None:
            # Rows written before the timestamp existed (or built directly in code)
            # have no age to compare against; the OTP page rotates them on view.
            return False
        return timezone.now() - self.otp_created_at > self.OTP_VALIDITY

    def get_otp_display(self) -> str:
        """Return the OTP in the format 'credential_id.otp' for display within the admin view.

        Returns:
            The str to display.
        """
        if self.otp_is_expired():
            return 'OTP no longer valid'
        return f'{self.issued_credential_model.id}.{self.otp}'

    @transaction.atomic
    def check_otp(self, otp: str) -> bool:
        """Check if the provided OTP matches the stored OTP.

        Args:
            otp: The OTP to check.

        Returns:
            True if the OTP is valid, False otherwise.
        """
        # Lock and reload before checking so stale requests cannot restore a consumed OTP.
        try:
            self.refresh_from_db(from_queryset=RemoteDeviceCredentialDownloadModel.objects.select_for_update())
        except RemoteDeviceCredentialDownloadModel.DoesNotExist:
            return False

        if self.otp_is_expired():
            return False
        matches = constant_time_compare(otp, self.otp)
        if not matches:
            self.attempts += 1
            self.save(update_fields=['attempts'])
            return False
        self.otp = '-'
        self.download_token = secrets.token_urlsafe(32)
        self.token_created_at = timezone.now()
        self.save()
        return True

    def check_token(self, token: str) -> bool:
        """Check if the provided token matches the stored token and whether it is still valid.

        Args:
            token: The token to check.

        Returns:
            True if the token is valid, false otherwise.
        """
        if not self.download_token or not self.token_created_at:
            return False
        if timezone.now() - self.token_created_at > self.TOKEN_VALIDITY:
            self.delete()
            return False

        return constant_time_compare(token, self.download_token)

    def consume_token(self) -> None:
        """Invalidate the download token after the credential has been delivered."""
        self.download_token = ''
        self.token_created_at = None
        self.save(update_fields=['download_token', 'token_created_at'])
