# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Custom user model with role-based access control.

Defines a ``BuiltinRole`` enum whose values are human-readable group names
(e.g. ``'Admin'``) and a ``TrustpointUser`` model whose ``role`` field
is a foreign key to ``django.contrib.auth.models.Group``.
"""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
import sys
import time
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, ClassVar
from zoneinfo import available_timezones

from django.apps import apps
from django.conf import settings
from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import AbstractUser, AnonymousUser, Group, Permission, UserManager
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models, transaction
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.utils.translation import gettext_lazy as _
from django.views.decorators.debug import sensitive_variables
from django_otp.models import Device, ThrottlingMixin, TimestampMixin
from django_otp.oath import TOTP

from util.encrypted_fields import EncryptedTextField

if TYPE_CHECKING:
    from management.models.organization import OrganizationModel


logger = logging.getLogger(__name__)

SERVICE_ACCOUNT_PERMISSION_CODENAMES = frozenset({'use_rest_api'})
USAGE_WRITE_INTERVAL = timedelta(minutes=1)


def record_service_account_event(
    account: TrustpointUser,
    operation_type: str,
    actor: TrustpointUser | AnonymousUser | None = None,
    *,
    details: dict[str, object] | None = None,
) -> None:
    """Append one service-account audit entry; a broken audit backend must not block the operation."""
    from management.models import AuditLog  # noqa: PLC0415

    try:
        AuditLog.create_entry(
            operation_type=operation_type,
            target=account,
            target_display=f'Service account: {account.username}',
            actor=actor if isinstance(actor, TrustpointUser) else None,
            details=details or {},
        )
    except Exception:
        logger.exception('Failed to audit service account event %s for %s', operation_type, account.username)


class BuiltinRole(models.TextChoices):
    """Canonical names of built-in Trustpoint roles."""

    ADMIN = 'Admin', _('Admin')
    SERVICE = 'Service Account', _('Service Account')

    PKI_ADMIN = 'PKI Administrator', _('PKI Administrator')
    DEVICE_OPERATOR = 'Device Operator', _('Device Operator')
    SYSTEM_ADMIN = 'System Administrator', _('System Administrator')
    WORKFLOW_ADMIN = 'Workflow Administrator', _('Workflow Administrator')
    WORKFLOW_APPROVER = 'Workflow Approver', _('Workflow Approver')
    SECURITY_AUDITOR = 'Security Auditor', _('Security Auditor')

    @classmethod
    def get_service_group(cls) -> Group:
        """Return the dedicated group used by service accounts."""
        group, created = Group.objects.get_or_create(name=cls.SERVICE.value)
        if created:
            group.permissions.set(
                Permission.objects.filter(
                    content_type__app_label='users',
                    content_type__model='apppermission',
                    codename__in=SERVICE_ACCOUNT_PERMISSION_CODENAMES,
                )
            )
        return group


class GroupProfile(models.Model):
    """Extended attributes for a Django ``Group`` used as a role.

    Stores per-group flags that control which Django permission attributes
    (``is_staff``, ``is_superuser``) are granted to users assigned to
    the group.  Created automatically alongside each group via the
    ``GroupPermissionForm``.
    """

    group = models.OneToOneField(
        Group,
        on_delete=models.CASCADE,
        related_name='profile',
        verbose_name=_('group'),
    )
    grants_staff = models.BooleanField(
        default=False,
        verbose_name=_('staff status'),
        help_text=_('Users with this role can log into the admin site.'),
    )
    grants_superuser = models.BooleanField(
        default=False,
        verbose_name=_('superuser status'),
        help_text=_('Users with this role have all permissions without explicitly assigning them.'),
    )
    is_builtin = models.BooleanField(
        default=False,
        verbose_name=_('built-in role'),
        help_text=_('Identifies a role provided by Trustpoint.'),
    )
    is_modification_protected = models.BooleanField(
        default=False,
        verbose_name=_('modification-protected role'),
        help_text=_('Prevents the role from being modified.'),
    )
    is_deletion_protected = models.BooleanField(
        default=False,
        verbose_name=_('deletion-protected role'),
        help_text=_('Prevents the role from being deleted.'),
    )

    class Meta:
        """Metaclass for GroupProfile."""

        verbose_name = _('group profile')
        verbose_name_plural = _('group profiles')

    def __str__(self) -> str:
        """Return a human-readable representation of the profile."""
        return f'Profile for {self.group.name}'

    @transaction.atomic
    def save(self, *args: Any, **kwargs: Any) -> None:
        """Apply role grants to existing human accounts in the same transaction."""
        super().save(*args, **kwargs)
        self.refresh_from_db(fields=['grants_staff', 'grants_superuser'])
        TrustpointUser.objects.filter(role_id=self.group_id, account_type=TrustpointUser.AccountType.HUMAN).update(
            is_staff=self.grants_staff,
            is_superuser=self.grants_superuser,
        )


def lock_admin_role() -> None:
    """Serialize final-admin checks and writes; the caller must hold a transaction."""
    Group.objects.select_for_update().filter(name=BuiltinRole.ADMIN).first()


class TrustpointUserManager(UserManager['TrustpointUser']):
    """Custom manager that handles the required ``role`` field for ``createsuperuser``."""

    def _get_default_org(self) -> OrganizationModel:
        """Create default organization."""
        org_model = apps.get_model('management', 'OrganizationModel')
        org, _created = org_model.objects.get_or_create(
            pk=1,
            defaults={
                'name': 'trustpoint',
                'organization': 'trustpoint',
                'organization_unit': 'Industrial Security',
                'state': 'BW',
                'locality': 'Freudenstadt',
            },
        )
        return org

    def create_superuser(
        self,
        username: str,
        email: str | None = None,
        password: str | None = None,
        **extra_fields: Any,
    ) -> TrustpointUser:
        """Create a superuser and assign the Admin role automatically.

        Args:
            username: The username for the new superuser.
            email: Optional email address.
            password: The password for the new superuser.
            **extra_fields: Additional fields passed to the model.

        Returns:
            The newly created superuser instance.
        """
        if 'role' not in extra_fields and 'role_id' not in extra_fields:
            admin_group, _ = Group.objects.get_or_create(name=BuiltinRole.ADMIN.value)
            GroupProfile.objects.get_or_create(
                group=admin_group,
                defaults={'grants_staff': True, 'grants_superuser': True},
            )
            extra_fields['role'] = admin_group
        if 'organization' not in extra_fields:
            extra_fields['organization'] = self._get_default_org()
        return super().create_superuser(username, email, password, **extra_fields)

    def create_user(
        self,
        username: str,
        email: str | None = None,
        password: str | None = None,
        **extra_fields: Any,
    ) -> TrustpointUser:
        """Create a user and assign the default role automatically.

        Args:
            username: The username for the new user.
            email: Optional email address.
            password: The password for the new user.
            **extra_fields: Additional fields passed to the model.

        Returns:
            The newly created TrustpointUser instance.
        """
        if 'role' not in extra_fields and 'role_id' not in extra_fields:
            if extra_fields.get('account_type') == TrustpointUser.AccountType.SERVICE:
                extra_fields['role'] = BuiltinRole.get_service_group()
            else:
                default_group, _ = Group.objects.get_or_create(name=BuiltinRole.DEVICE_OPERATOR.value)
                extra_fields['role'] = default_group
        if 'organization' not in extra_fields:
            extra_fields['organization'] = self._get_default_org()
        return super().create_user(username, email, password, **extra_fields)


class TrustpointUser(AbstractUser):
    """Custom user model that adds a role field to the standard Django user.

    The ``role`` foreign key points to a ``Group`` instance. Full saves and
    changes to permission fields synchronise Django's ``is_staff`` /
    ``is_superuser`` flags and the user's ``groups`` M2M relation so that
    the user belongs to exactly the group referenced by ``role``.
    """

    class LanguageChoices(models.TextChoices):
        """Supported UI languages for a user."""

        DE = 'de', _('German')
        EN = 'en', _('English')

    class ThemeChoices(models.TextChoices):
        """Supported themes for a user."""

        LIGHT = 'light', _('Light')
        DARK = 'dark', _('Dark')

    class ViewModeChoices(models.TextChoices):
        """Available dashboard presentation modes for a user."""

        STANDARD = 'standard', _('Standard View')
        SIMPLIFIED = 'simplified', _('Simplified View')

    class DateFormatChoices(models.TextChoices):
        """Date/time display formats for a user."""

        DD_MM_YYYY_24 = '0', 'dd/MM/yyyy HH:mm'
        MM_DD_YYYY_24 = '1', 'MM/dd/yyyy HH:mm'
        DD_MMM_YYYY_24 = '2', 'dd MMM yyyy HH:mm'
        DD_MMM_YYYY_12 = '3', 'dd MMM yyyy hh:mm a'
        DD_MMMM_YYYY_24_SEC = '4', 'dd MMMM yyyy HH:mm:ss'
        DD_MMMM_YYYY_12_SEC = '5', 'dd MMMM yyyy hh:mm:ss a'
        YYYY_MM_DD_24_SEC = '6', 'yyyy-MM-dd HH:mm:ss'
        ISO_LIKE = '7', "yyyy-MM-dd'T'HH:mm:ss"

    class AccountType(models.TextChoices):
        """Account type choices."""

        HUMAN = 'HUMAN', _('Human')
        SERVICE = 'SERVICE', _('Service')

    account_type = models.CharField(
        max_length=10,
        choices=AccountType.choices,
        default=AccountType.HUMAN,
        verbose_name=_('account type'),
        help_text=_('Human accounts have interactive Web UI login; service accounts use API credentials or mTLS.'),
    )

    role = models.ForeignKey(
        Group,
        on_delete=models.PROTECT,
        related_name='trustpoint_users',
        verbose_name=_('role'),
    )

    organization = models.ForeignKey(
        'management.OrganizationModel',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='org_users',
        verbose_name=_('organization'),
    )

    language = models.CharField(
        max_length=10,
        choices=LanguageChoices.choices,
        default=LanguageChoices.EN,
        verbose_name=_('language'),
        help_text=_('Language used for the web interface for this user.'),
    )

    timezone = models.CharField(
        max_length=64,
        choices=sorted((tz, tz) for tz in available_timezones()),
        default='UTC',
        verbose_name=_('timezone'),
        help_text=_('Timezone used for displaying dates and times for this user.'),
    )

    date_format = models.CharField(
        max_length=1,
        choices=DateFormatChoices.choices,
        default=DateFormatChoices.YYYY_MM_DD_24_SEC,
        verbose_name=_('date format'),
        help_text=_('Date and time format displayed for this user.'),
    )

    theme = models.CharField(
        max_length=10,
        choices=ThemeChoices.choices,
        default=ThemeChoices.DARK,
        verbose_name=_('theme'),
        help_text=_('Preferred appearance mode for this user.'),
    )

    view_mode = models.CharField(
        max_length=10,
        choices=ViewModeChoices.choices,
        default=ViewModeChoices.STANDARD,
        verbose_name=_('view mode'),
        help_text=_('Choose between standard and simplified views.'),
    )

    must_change_password = models.BooleanField(
        default=False,
        verbose_name=_('must change password'),
        help_text=_('Require this user to change their password at the next login.'),
    )

    oidc_issuer = models.URLField(
        max_length=255,
        blank=True,
        default='',
        verbose_name=_('single sign-on issuer'),
        help_text=_('Issuer of the external identity provider bound to this account.'),
    )
    oidc_subject = models.CharField(
        max_length=255,
        blank=True,
        default='',
        verbose_name=_('single sign-on subject'),
        help_text=_('Subject identifier the identity provider asserts for this account.'),
    )
    oidc_sessions_revoked_at = models.DateTimeField(null=True, editable=False)
    oidc_lifecycle_observed_at = models.DateTimeField(null=True, editable=False)
    api_token_version = models.PositiveIntegerField(default=0, editable=False)

    password_changed_at = models.DateTimeField(null=True, blank=True, default=None)
    previous_password = models.CharField(max_length=255, blank=True, default='')
    failed_login_attempts = models.PositiveIntegerField(default=0)
    blocked_by_failed_logins = models.BooleanField(default=False)
    failed_login_locked_until = models.DateTimeField(null=True, blank=True, default=None)

    objects = TrustpointUserManager()  # type: ignore[misc]
    oidc_role: Group | None = None
    _group_perm_cache: set[str]
    _user_perm_cache: set[str]
    _perm_cache: set[str]

    class Meta:
        """Model metadata."""

        verbose_name = _('user')
        verbose_name_plural = _('users')
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(
                fields=['oidc_issuer', 'oidc_subject'],
                condition=models.Q(oidc_subject__gt=''),
                name='unique_oidc_identity',
            ),
        ]

    def __str__(self) -> str:
        """Return a human-readable representation of the user."""
        account_type = f' ({self.get_account_type_display()})' if self.account_type != self.AccountType.HUMAN else ''
        return f'Username: {self.username}, Role: {self.role.name}{account_type}'

    @property
    def profile_initials(self) -> str:
        """Return name initials, falling back to the username initial."""
        if self.first_name and self.last_name:
            return f'{self.first_name[0]}{self.last_name[0]}'.upper()
        return self.username[:1].upper()

    def clean(self) -> None:
        """Validate model constraints."""
        super().clean()

        # Service accounts cannot be staff or superusers
        if self.account_type == self.AccountType.SERVICE and (self.is_staff or self.is_superuser):
            msg = _('Service accounts cannot be staff or superusers.')
            raise ValidationError(msg)

    def apply_oidc_role(self, role: Group) -> None:
        """Use the mapped role's grants for this request while retaining the account's stored role."""
        self.oidc_role = role
        profile = getattr(role, 'profile', None)
        self.is_staff = bool(profile and profile.grants_staff)
        self.is_superuser = bool(profile and profile.grants_superuser)
        if not self.is_superuser:
            # Django's model backends share these caches across permission checks.
            self._group_perm_cache = {
                f'{app}.{codename}'
                for app, codename in role.permissions.values_list('content_type__app_label', 'codename')
            }
            self._user_perm_cache = set()
            self._perm_cache = self._group_perm_cache

    @transaction.atomic
    def save(self, *args: Any, **kwargs: Any) -> None:
        """Synchronise role grants and membership only when saving permission fields.

        Existing users lock their row before reading grants. New users lock the
        role profile so a grant update cannot miss their uncommitted insertion.
        """
        update_fields = kwargs.get('update_fields')
        sync_role = update_fields is None or bool(
            set(update_fields) & {'role', 'role_id', 'account_type', 'is_staff', 'is_superuser'}
        )
        if sync_role:
            existing_user = None
            if self.pk:
                existing_user = (
                    type(self)
                    .objects.select_for_update()
                    .filter(pk=self.pk)
                    .only('oidc_sessions_revoked_at', 'oidc_lifecycle_observed_at', 'api_token_version')
                    .first()
                )
            if existing_user is not None and update_fields is None:
                # A stale full save must preserve a concurrent lifecycle decision.
                self.oidc_sessions_revoked_at = existing_user.oidc_sessions_revoked_at
                self.oidc_lifecycle_observed_at = existing_user.oidc_lifecycle_observed_at
                self.api_token_version = existing_user.api_token_version
            if self.account_type == self.AccountType.SERVICE:
                self.is_staff = False
                self.is_superuser = False
            else:
                profiles = GroupProfile.objects.filter(group_id=self.role_id)
                if existing_user is None:
                    profiles = profiles.select_for_update()
                profile = profiles.first()
                self.is_superuser = profile.grants_superuser if profile else False
                self.is_staff = profile.grants_staff if profile else False
            if update_fields is not None:
                kwargs['update_fields'] = set(update_fields) | {'is_staff', 'is_superuser'}

        if self.password_changed_at is None and self.has_usable_password():
            self.password_changed_at = self.date_joined or timezone.now()
        super().save(*args, **kwargs)
        if sync_role:
            self.groups.set([self.role])

    def set_password(self, raw_password: str | None) -> None:
        """Hash a password while retaining only the immediately prior hash."""
        if self.pk and self.has_usable_password():
            self.previous_password = self.password
        super().set_password(raw_password)
        self.password_changed_at = timezone.now()

    def password_is_expired(self) -> bool:
        """Evaluate password expiry against the current global policy."""
        if settings.TRUSTPOINT_IS_BOOTSTRAP:
            return False
        policy_model = apps.get_model('management', 'PasswordPolicy')
        policy = policy_model.objects.filter(pk=1).first() or policy_model()
        return policy.password_expired(self.password_changed_at or self.date_joined)


class OidcBrowserSession(models.Model):
    """Authorize one browser session until its next IdP check or revocation."""

    user = models.ForeignKey(TrustpointUser, on_delete=models.CASCADE)
    provider = models.CharField(max_length=64)
    subject = models.CharField(max_length=64)
    sid = models.CharField(max_length=64, blank=True)
    mapped_role = models.ForeignKey(Group, on_delete=models.SET_NULL, null=True, related_name='+')
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        """Index provider logout selectors."""

        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=['provider', 'sid']),
            models.Index(fields=['provider', 'subject']),
        ]

    def __str__(self) -> str:
        """Identify the local browser session."""
        return f'OIDC browser session {self.pk}'


class OidcLogoutEvent(models.Model):
    """Remember recent provider logouts so retries and late callbacks are safe."""

    provider = models.CharField(max_length=64)
    token_id = models.CharField(max_length=64)
    subject = models.CharField(max_length=64, blank=True)
    sid = models.CharField(max_length=64, blank=True)
    received_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        """Limit each provider logout token to one recorded event."""

        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=['provider', 'token_id'], name='unique_oidc_logout_event'),
        ]

    def __str__(self) -> str:
        """Identify the recorded logout notification."""
        return f'OIDC logout event {self.pk}'


def is_last_admin_user(user: TrustpointUser, *, lock: bool = False) -> bool:
    """Return whether deleting or demoting this user would remove the final admin."""
    if user.role.name != BuiltinRole.ADMIN:
        return False
    if lock:
        # All deletion/demotion paths lock the same row until their transaction ends.
        Group.objects.select_for_update().get(pk=user.role_id)
        user.refresh_from_db(fields=['role', 'is_active', 'account_type'])
    return (
        user.role.name == BuiltinRole.ADMIN
        and user.is_active
        and user.account_type == TrustpointUser.AccountType.HUMAN
        and not TrustpointUser.objects.filter(
            role=user.role,
            is_active=True,
            account_type=TrustpointUser.AccountType.HUMAN,
        )
        .exclude(pk=user.pk)
        .exists()
    )


class AppPermission(models.Model):
    """Host model for Trustpoint-wide application permissions.

    This model is not intended to store database records.
    Django creates the permissions declared in ``Meta.permissions``
    in ``auth_permission`` during migrations.
    """

    class Meta:
        """Configure the unmanaged application-permission model."""

        managed = False
        default_permissions = ()

        permissions: ClassVar[list[tuple[str, Any]]] = [
            # -----------------------------------------------------------------
            # User and access management
            # -----------------------------------------------------------------
            ('manage_users', _('Can manage users')),
            ('manage_roles', _('Can manage roles')),
            ('manage_organizations', _('Can manage organizations')),
            (
                'manage_service_accounts',
                _('Can manage service accounts'),
            ),
            ('use_rest_api', _('Can use the REST API')),
            ('access_mcp', _('Can access the MCP server')),
            # -----------------------------------------------------------------
            # PKI configuration
            # -----------------------------------------------------------------
            ('manage_cas', _('Can manage certificate authorities')),
            ('manage_ras', _('Can manage registration authorities')),
            ('manage_domains', _('Can manage domains')),
            ('manage_truststores', _('Can manage trust stores')),
            (
                'manage_certificate_profiles',
                _('Can manage certificate profiles'),
            ),
            (
                'manage_crypto_backends',
                _('Can manage cryptographic backends'),
            ),
            # -----------------------------------------------------------------
            # Certificate lifecycle
            # -----------------------------------------------------------------
            (
                'issue_certificates',
                _('Can issue certificates'),
            ),
            (
                'revoke_certificates',
                _('Can revoke certificates'),
            ),
            (
                'download_credentials',
                _('Can download private credentials'),
            ),
            (
                'view_help_pages',
                _('Can view help pages'),
            ),
            # -----------------------------------------------------------------
            # Device lifecycle
            # -----------------------------------------------------------------
            ('manage_devices', _('Can manage devices')),
            ('manage_gds_push', _('Can push OPC UA GDS certificates and trust lists')),
            # -----------------------------------------------------------------
            # Automation and integration
            # -----------------------------------------------------------------
            (
                'manage_certificate_discovery',
                _('Can manage certificate discovery'),
            ),
            (
                'manage_signer',
                _('Can manage signer'),
            ),
            (
                'manage_traceability_credentials',
                _('Can manage Traceability Credentials'),
            ),
            # -----------------------------------------------------------------
            # Workflow engine
            # -----------------------------------------------------------------
            ('manage_workflows', _('Can manage workflows')),
            (
                'approve_workflows',
                _('Can approve workflows'),
            ),
            # -----------------------------------------------------------------
            # System administration
            # -----------------------------------------------------------------
            (
                'manage_system_configuration',
                _('Can manage system configuration'),
            ),
            (
                'manage_security_configuration',
                _('Can manage security configuration'),
            ),
            ('manage_backups', _('Can manage backups')),
            (
                'manage_notifications',
                _('Can manage notification settings'),
            ),
            (
                'manage_tls_webserver_configuration',
                _('Can manage TLS webserver configuration'),
            ),
            # -----------------------------------------------------------------
            # Monitoring and audit
            # -----------------------------------------------------------------
            ('view_audit_log', _('Can view the audit log')),
            ('add_audit_log', _('Can add external audit log entries')),
            ('view_system_logs', _('Can view system logs')),
            ('view_metrics', _('Can view system metrics')),
        ]

    def __str__(self) -> str:
        """Return a string representation for the AppPermission."""
        return 'app_permission_model'


class ServiceAccountCredential(models.Model):
    """API Key credentials for service account authentication.

    Stores metadata for API key credentials (client ID/secret)
    used by service accounts for non-interactive API access.
    """

    service_account = models.ForeignKey(
        TrustpointUser,
        on_delete=models.CASCADE,
        related_name='service_credentials',
        verbose_name=_('service account'),
        limit_choices_to={'account_type': TrustpointUser.AccountType.SERVICE},
    )

    client_id = models.CharField(
        max_length=255,
        unique=True,
        verbose_name=_('client ID'),
        help_text=_('Unique identifier for API key authentication.'),
    )

    hashed_secret = models.CharField(
        max_length=255,
        verbose_name=_('hashed secret'),
        help_text=_('Hashed API secret for API key authentication.'),
    )

    created_at = models.DateTimeField(
        auto_now_add=True,
        verbose_name=_('created at'),
    )

    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name=_('expires at'),
        help_text=_('Optional expiration date for the credential.'),
    )

    last_used = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name=_('last used'),
    )

    usage_count = models.PositiveIntegerField(
        default=0,
        verbose_name=_('usage count'),
        help_text=_('Number of times this credential has been used for authentication.'),
    )

    is_active = models.BooleanField(
        default=True,
        verbose_name=_('active'),
        help_text=_('Deactivate to revoke access without deleting the credential.'),
    )

    description = models.TextField(
        blank=True,
        verbose_name=_('description'),
        help_text=_('Optional description of this credential.'),
    )

    class Meta:
        """Metaclass for ServiceAccountCredential."""

        verbose_name = _('service account credential')
        verbose_name_plural = _('service account credentials')
        indexes = [  # noqa: RUF012
            models.Index(fields=['client_id']),
            models.Index(fields=['service_account', 'is_active']),
        ]

    def __str__(self) -> str:
        """Return a human-readable representation of the credential."""
        return f'{self.client_id} - {self.service_account.username}'

    def clean(self) -> None:
        """Validate credential constraints."""
        super().clean()

        # Verify service account type
        if self.service_account.account_type != TrustpointUser.AccountType.SERVICE:
            msg = _('Credentials can only be associated with service accounts.')
            raise ValidationError(msg)

    def is_expired(self) -> bool:
        """Check whether this credential has expired."""
        from management.models import AccountSecurityConfig  # noqa: PLC0415

        maximum_age = AccountSecurityConfig.get().api_credential_expiry_days
        expiry = self.effective_expiry(maximum_age)
        return expiry is not None and timezone.now() >= expiry

    def effective_expiry(self, maximum_age_days: int | None) -> datetime | None:
        """Use the earlier of the explicit expiry and the account security lifetime."""
        expiry = self.expires_at
        if maximum_age_days:
            policy_expiry = self.created_at + timedelta(days=maximum_age_days)
            expiry = min(expiry, policy_expiry) if expiry is not None else policy_expiry
        return expiry

    def is_valid(self) -> bool:
        """Check if the credential is valid (active and not expired)."""
        if not self.is_active:
            return False

        return not self.is_expired()

    def fingerprint(self) -> str:
        """Return the stable token fingerprint bound to this credential."""
        return salted_hmac(
            'users.service-account-credential',
            self.hashed_secret,
            algorithm='sha1',
        ).hexdigest()

    @classmethod
    def for_token(cls, user: TrustpointUser, client_id: str) -> ServiceAccountCredential | None:
        """Return the active credential named by a token, if it still belongs to the user."""
        return cls.objects.filter(
            client_id=client_id,
            service_account=user,
            is_active=True,
        ).first()

    def record_usage(self) -> None:
        """Record usage at most once per minute so API polling does not write every request."""
        now = timezone.now()
        if self.last_used is not None and now - self.last_used < USAGE_WRITE_INTERVAL:
            return
        self.last_used = now
        type(self).objects.filter(pk=self.pk).update(
            last_used=self.last_used,
            usage_count=models.F('usage_count') + 1,
        )

    @staticmethod
    def generate_client_id() -> str:
        """Generate a unique client ID."""
        return f'sa_{secrets.token_urlsafe(32)}'

    @staticmethod
    def generate_secret() -> str:
        """Generate a secure random API secret."""
        return secrets.token_urlsafe(48)

    @classmethod
    def issue(
        cls,
        service_account: TrustpointUser,
        *,
        description: str = '',
        actor: TrustpointUser | AnonymousUser | None = None,
    ) -> tuple[ServiceAccountCredential, str]:
        """Create one active credential and return it with its plaintext secret, which is never stored."""
        secret = cls.generate_secret()
        credential = cls.objects.create(
            service_account=service_account,
            client_id=cls.generate_client_id(),
            hashed_secret=make_password(secret, hasher='unsalted_sha256'),
            description=description or f'API key for {service_account.username}',
        )
        record_service_account_event(
            service_account,
            'SERVICE_ACCOUNT_CREDENTIAL_ISSUED',
            actor,
            details={'client_id': credential.client_id, 'description': credential.description},
        )
        return credential, secret

    def revoke(self, *, actor: TrustpointUser | AnonymousUser | None = None) -> None:
        """Deactivate this credential and record who revoked it."""
        self.is_active = False
        self.save(update_fields=['is_active'])
        record_service_account_event(
            self.service_account,
            'SERVICE_ACCOUNT_CREDENTIAL_REVOKED',
            actor,
            details={'client_id': self.client_id},
        )


class UserClientCertificate(models.Model):
    """Associate each client certificate with one user, allowing multiple certificates per user."""

    identifier = models.CharField(max_length=255, verbose_name=_('Identifier'))
    is_active = models.BooleanField(default=True, verbose_name=_('active'))

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='client_certificates',
        verbose_name=_('user'),
    )
    certificate = models.OneToOneField(
        'pki.CertificateModel',
        on_delete=models.PROTECT,
        related_name='user_client_certificate',
        verbose_name=_('client certificate'),
    )

    class Meta:
        """Model metadata."""

        verbose_name = _('user client certificate')
        verbose_name_plural = _('user client certificates')
        constraints: ClassVar = [
            models.UniqueConstraint(fields=['user', 'identifier'], name='unique_user_client_certificate_identifier'),
        ]

    def __str__(self) -> str:
        """Identify the certificate and its associated user."""
        return f'{self.identifier} for user {self.user_id}'


MAX_TOKEN_LENGTH = 64
RECOVERY_CODE_COUNT = 10


def new_otp_key() -> str:
    """Generate a cryptographically random 160-bit authenticator secret."""
    return secrets.token_hex(20)


class UserOTPDevice(TimestampMixin, ThrottlingMixin, Device):  # type: ignore[misc]
    """One encrypted authenticator per human user.

    Use django_otp.verify_token() for atomic verification of a freshly loaded,
    locked device. For enrollment, load the unconfirmed device with
    select_for_update() inside transaction.atomic(), verify its first code, then
    set confirmed=True. Only confirmed devices may be used to complete a login.
    Password checks and enrollment session expiry belong in the calling flow.
    """

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='otp_devices',
        limit_choices_to={'account_type': 'HUMAN'},
    )
    name = models.CharField(max_length=64, default='Authenticator')
    key = EncryptedTextField(
        default=new_otp_key,
        editable=False,
        validators=[RegexValidator(r'\A[0-9a-f]{40}\Z', _('Invalid OTP secret.'))],
    )
    confirmed = models.BooleanField(default=False, editable=False)
    last_t = models.BigIntegerField(default=-1, editable=False)

    class Meta(Device.Meta):  # type: ignore[misc]
        """Enforce one device per user and require verification before confirmation."""

        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=['user'], name='unique_user_otp_device'),
            models.CheckConstraint(condition=models.Q(last_t__gte=-1), name='user_otp_valid_last_t'),
            models.CheckConstraint(
                condition=models.Q(confirmed=False) | models.Q(last_t__gte=0),
                name='user_otp_confirmed_has_verified_token',
            ),
        ]

    def get_throttle_factor(self) -> int:
        """Use django-otp's exponential backoff, starting at one second."""
        return 1

    @sensitive_variables()
    def verify_token(self, token: str) -> bool:
        """Verify a TOTP or consume a recovery code; the caller must lock this device."""
        if (
            self.pk is None
            or not settings.TRUSTPOINT_IS_OPERATIONAL
            or settings.TRUSTPOINT_IS_BOOTSTRAP
            or not self.user.is_active
            or self.user.account_type != 'HUMAN'
        ):
            return False
        allowed, _details = self.verify_is_allowed()
        if not allowed:
            return False
        token = token.strip() if isinstance(token, str) and len(token) <= MAX_TOKEN_LENGTH else ''
        verified = False
        if re.fullmatch(r'[0-9]{6}', token):
            totp = TOTP(bytes.fromhex(self.key), step=30, digits=6)
            totp.time = time.time()
            verified = totp.verify(int(token), tolerance=1, min_t=self.last_t + 1)
            if verified:
                self.last_t = totp.t()
        elif self.confirmed and re.fullmatch(r'[0-9a-fA-F-]{32,35}', token):
            digest = hashlib.sha256(token.replace('-', '').lower().encode('ascii')).hexdigest()
            verified = (
                self.recovery_codes.filter(code_hash=digest, used_at__isnull=True).update(
                    used_at=timezone.now(),
                )
                == 1
            )
        if verified:
            self.throttle_reset(commit=False)
            self.set_last_used_timestamp(commit=False)
            self.save(
                update_fields=[
                    'last_t',
                    'last_used_at',
                    'throttling_failure_count',
                    'throttling_failure_timestamp',
                ]
            )
        else:
            self.throttle_increment()
        return verified

    @sensitive_variables()
    def generate_recovery_codes(self) -> list[str]:
        """Replace recovery codes after caller reauthentication; return plaintext once."""
        if not settings.TRUSTPOINT_IS_OPERATIONAL or settings.TRUSTPOINT_IS_BOOTSTRAP:
            raise ValidationError(_('OTP is unavailable during initial setup.'))
        with transaction.atomic(using=self._state.db):
            device = type(self).objects.using(self._state.db).select_for_update().get(pk=self.pk, user_id=self.user_id)
            if not device.confirmed or not device.user.is_active or device.user.account_type != 'HUMAN':
                raise ValidationError(_('Recovery codes require an active human account and confirmed authenticator.'))
            # 128 random bits per code permit SHA-256 storage without a password-derived hash.
            codes = [secrets.token_hex(16) for _index in range(RECOVERY_CODE_COUNT)]
            device.recovery_codes.all().delete()
            device.recovery_codes.bulk_create(
                [
                    UserOTPRecoveryCode(device=device, code_hash=hashlib.sha256(code.encode('ascii')).hexdigest())
                    for code in codes
                ]
            )
            return ['-'.join(code[i : i + 8] for i in range(0, len(code), 8)) for code in codes]


class UserOTPRecoveryCode(models.Model):
    """A single-use recovery-code hash belonging to an authenticator."""

    device = models.ForeignKey(UserOTPDevice, on_delete=models.CASCADE, related_name='recovery_codes')
    code_hash = models.CharField(max_length=64, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    used_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        """Keep recovery-code hashes unique within each device."""

        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(fields=['device', 'code_hash'], name='unique_user_otp_recovery_code'),
        ]

    def __str__(self) -> str:
        """Identify the record without exposing the hash."""
        return f'OTP recovery code {self.pk} for device {self.device_id}'


# Preserve the import path used by existing migrations without keeping a separate model module.
sys.modules['users.otp_models'] = sys.modules[__name__]
sys.modules['users'].__dict__['otp_models'] = sys.modules[__name__]
