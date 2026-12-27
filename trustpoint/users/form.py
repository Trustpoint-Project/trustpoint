# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Forms for creating and updating Trustpoint users and managing groups."""

from typing import Any, ClassVar, cast, override
from zoneinfo import available_timezones

from django import forms
from django.contrib.auth.forms import PasswordChangeForm, SetPasswordForm, UserCreationForm
from django.contrib.auth.models import Group, Permission
from django.db import transaction
from django.utils.translation import gettext_lazy as _

from management.models import OidcAuthenticationConfig, PasswordPolicy
from management.models.organization import OrganizationModel

from .models import (
    MAX_TOKEN_LENGTH,
    BuiltinRole,
    GroupProfile,
    TrustpointUser,
    UserClientCertificate,
    UserOTPDevice,
    is_last_admin_user,
)


class TrustpointUserCreationForm(UserCreationForm[TrustpointUser]):
    """Form for creating a new TrustpointUser with an explicit role selection.

    The ``role`` and optional ``organization`` fields are rendered as
    dropdowns listing every available Group / Organization.
    """

    class Meta(UserCreationForm.Meta):
        """Metaclass extending the standard UserCreationForm with the role field."""

        model = TrustpointUser
        fields = (
            *UserCreationForm.Meta.fields,
            'first_name',
            'last_name',
            'email',
            'role',
            'organization',
            'must_change_password',
        )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply Bootstrap form-control class to every field widget."""
        super().__init__(*args, **kwargs)
        self.fields['first_name'].required = False
        self.fields['first_name'].label = _('First name (optional)')
        self.fields['last_name'].required = False
        self.fields['last_name'].label = _('Last name (optional)')
        self.fields['email'].required = False
        self.fields['email'].label = _('Email (optional)')
        self.fields['must_change_password'].label = _('Require password change on next login')
        self.fields['must_change_password'].widget.attrs['class'] = 'form-check-input'
        role_field = cast('forms.ModelChoiceField[Group]', self.fields['role'])
        role_field.queryset = Group.objects.exclude(name=BuiltinRole.SERVICE.value)
        organization_field = cast('forms.ModelChoiceField[OrganizationModel]', self.fields['organization'])
        organization_field.required = False
        organization_field.queryset = OrganizationModel.objects.all()
        organization_field.empty_label = _('No organization')
        for field in self.fields.values():
            if field.widget.input_type != 'checkbox':
                field.widget.attrs['class'] = 'form-control'


class TrustpointUserProfileForm(forms.ModelForm[TrustpointUser]):
    """Form for editing the authenticated user's profile and preferences."""

    class Meta:
        """Metaclass limiting the form to personal profile and preference fields."""

        model = TrustpointUser
        fields: ClassVar = [
            'first_name',
            'last_name',
            'email',
            'role',
            'organization',
            'language',
            'timezone',
            'date_format',
            'theme',
            'view_mode',
            'date_joined',
            'last_login',
        ]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply the standard Bootstrap styling and populate permission-aware choices."""
        self.user = kwargs.pop('user', None)
        super().__init__(*args, **kwargs)
        self.fields['first_name'].required = False
        self.fields['last_name'].required = False
        self.fields['email'].required = False
        self.fields['date_joined'].label = _('Registration date')
        self.fields['date_joined'].disabled = True
        self.fields['last_login'].label = _('Last login')
        self.fields['last_login'].disabled = True

        language_field = cast('forms.TypedChoiceField', self.fields['language'])
        timezone_field = cast('forms.TypedChoiceField', self.fields['timezone'])
        date_format_field = cast('forms.TypedChoiceField', self.fields['date_format'])
        theme_field = cast('forms.TypedChoiceField', self.fields['theme'])
        view_mode_field = cast('forms.TypedChoiceField', self.fields['view_mode'])

        language_field.choices = TrustpointUser.LanguageChoices.choices
        timezone_field.choices = sorted((tz, tz) for tz in available_timezones())
        date_format_field.choices = TrustpointUser.DateFormatChoices.choices
        theme_field.choices = TrustpointUser.ThemeChoices.choices
        view_mode_field.choices = TrustpointUser.ViewModeChoices.choices
        theme_field.widget.attrs['data-theme-selector'] = 'true'

        # A mapped SSO role is session-only; never let it write a stored role.
        can_assign_roles = bool(
            self.user
            and self.user.is_authenticated
            and self.user.is_superuser
            and getattr(self.user, 'oidc_role', None) is None
        )
        if not can_assign_roles:
            self.fields['role'].disabled = True
            self.fields['organization'].disabled = True
        elif is_last_admin_user(self.instance):
            self.fields['role'].disabled = True

        role_field = self.fields.get('role')
        if role_field is not None:
            role_model_field = cast('forms.ModelChoiceField[Group]', role_field)
            role_model_field.queryset = Group.objects.exclude(name=BuiltinRole.SERVICE.value)
            role_field.widget.attrs['class'] = 'form-select'

        organization_field = self.fields.get('organization')
        if organization_field is not None:
            organization_field.required = False
            organization_model_field = cast('forms.ModelChoiceField[OrganizationModel]', organization_field)
            organization_model_field.queryset = OrganizationModel.objects.all()
            organization_model_field.empty_label = _('No organization')
            organization_field.widget.attrs['class'] = 'form-select'

        for field in self.fields.values():
            if not hasattr(field.widget, 'input_type') or field.widget.input_type != 'checkbox':
                field.widget.attrs['class'] = 'form-control'


class TrustpointPasswordChangeForm(PasswordChangeForm):
    """Form for changing a user's password after verifying the current password."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply the standard Bootstrap styling to password fields."""
        super().__init__(*args, **kwargs)
        self.fields['old_password'].label = _('Current password')
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-control'

    def clean_new_password1(self) -> str:
        """Require the new password to differ from the current password."""
        new_password = cast('str', self.cleaned_data['new_password1'])
        old_password = self.cleaned_data.get('old_password')
        if old_password and new_password == old_password:
            raise forms.ValidationError(_('The new password must differ from the current password.'))
        return new_password

    @override
    def save(self, commit: bool = True) -> TrustpointUser:
        """Persist only the password and its rotation history."""
        user = super().save(commit=False)
        if commit:
            user.save(update_fields=['password', 'previous_password', 'password_changed_at'])
        return user


class TrustpointPasswordSetForm(SetPasswordForm[TrustpointUser]):
    """Form for authorized managers to set another user's password."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply the standard Bootstrap styling to password fields."""
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-control'

    @override
    def save(self, commit: bool = True) -> TrustpointUser:
        """Persist only the password fields so a stale instance cannot revert account state."""
        user = super().save(commit=False)
        if commit:
            user.save(update_fields=['password', 'previous_password', 'password_changed_at'])
        return user


class TrustpointUserDetailsForm(forms.ModelForm[TrustpointUser]):
    """Edit a user's name and email address."""

    class Meta:
        """Limit this form to personal details."""

        model = TrustpointUser
        fields: ClassVar = ['first_name', 'last_name', 'email']


class TrustpointUserSsoLinkForm(TrustpointUserDetailsForm):
    """Admin form that binds a user to the configured external identity provider."""

    oidc_subject = forms.CharField(
        required=False,
        max_length=255,
        label=_('Single sign-on subject'),
        help_text=_('Subject identifier from the configured identity provider. Leave empty to unlink single sign-on.'),
    )

    class Meta(TrustpointUserDetailsForm.Meta):
        """Add the identity link to the personal details."""

        fields: ClassVar = [*TrustpointUserDetailsForm.Meta.fields, 'oidc_subject']

    def clean_oidc_subject(self) -> str:
        """Keep an unchanged link, otherwise validate it against the enabled provider."""
        subject = str(self.cleaned_data.get('oidc_subject') or '').strip()
        if not subject:
            self.instance.oidc_issuer = ''
            return subject
        if subject == str(self.instance.oidc_subject or '') and self.instance.oidc_issuer:
            # An unrelated edit must not move the account to a newly configured issuer.
            return subject
        config = OidcAuthenticationConfig.enabled_configs().only('issuer').first()
        if config is None:
            raise forms.ValidationError(_('Enable single sign-on before linking a subject.'))
        duplicate = (
            TrustpointUser.objects.filter(oidc_issuer=config.issuer, oidc_subject=subject)
            .exclude(pk=self.instance.pk)
            .exists()
        )
        if duplicate:
            raise forms.ValidationError(_('This subject is already linked to another account.'))
        self.instance.oidc_issuer = config.issuer
        return subject


class UserClientCertificateForm(forms.ModelForm[UserClientCertificate]):
    """Choose an identifier and re-authenticate before creating a login factor."""

    p12_password = forms.CharField(
        label=_('PKCS#12 password'),
        widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}),
        strip=False,
        min_length=8,
        max_length=128,
        help_text=_('The downloaded PKCS#12 file is encrypted with this password.'),
    )
    current_password = forms.CharField(
        label=_('Current password'),
        widget=forms.PasswordInput(attrs={'autocomplete': 'current-password'}),
        strip=False,
        required=False,
        help_text=_('Confirm your password before creating an additional login factor.'),
    )
    otp_token = forms.CharField(
        label=_('Authenticator code'),
        widget=forms.TextInput(attrs={'autocomplete': 'one-time-code'}),
        required=False,
        max_length=MAX_TOKEN_LENGTH,
        help_text=_('Required instead of the password when no local password is set or two-factor login is enforced.'),
    )

    class Meta:
        """Expose only the user-chosen identifier, download password and re-authentication."""

        model = UserClientCertificate
        fields: ClassVar = ['identifier', 'p12_password', 'current_password', 'otp_token']

    def __init__(self, *args: Any, oidc_reauth_verified: bool = False, **kwargs: Any) -> None:
        """Remember whether a recent OIDC re-authentication satisfies re-authentication."""
        self.oidc_reauth_verified = oidc_reauth_verified
        super().__init__(*args, **kwargs)

    def clean_identifier(self) -> str:
        """Reject identifiers already assigned to this user, including disabled certificates."""
        identifier: str = self.cleaned_data['identifier']
        if UserClientCertificate.objects.filter(user_id=self.instance.user_id, identifier=identifier).exists():
            raise forms.ValidationError(_('You already have a client certificate with this identifier.'))
        return identifier

    def clean(self) -> dict[str, Any]:
        """Require the password (or an authenticator code) that a login would require."""
        cleaned = super().clean() or {}
        if self.errors:
            return cleaned
        user = self.instance.user
        has_password = user.has_usable_password()
        if not has_password and self.oidc_reauth_verified:
            return cleaned
        if has_password and not user.check_password(str(cleaned.get('current_password') or '')):
            self.add_error('current_password', _('The current password is not correct.'))
            return cleaned
        if has_password and not PasswordPolicy.is_otp_required():
            return cleaned
        token = str(cleaned.get('otp_token') or '')
        if not token:
            self.add_error('otp_token', _('Enter a valid authenticator code.'))
            return cleaned
        with transaction.atomic():
            device = UserOTPDevice.objects.select_for_update().filter(user=user, confirmed=True).first()
            valid = device is not None and device.verify_token(token)
        if not valid:
            self.add_error('otp_token', _('Enter a valid authenticator code.'))
        return cleaned


class UserOTPResetForm(forms.Form):
    """Collect re-authentication before removing the signed-in authenticator."""

    current_password = forms.CharField(
        label=_('Current password'),
        widget=forms.PasswordInput(attrs={'autocomplete': 'current-password'}),
        strip=False,
        required=False,
        help_text=_('Confirm your password before resetting your authenticator.'),
    )
    otp_token = forms.CharField(
        label=_('Authenticator code'),
        widget=forms.TextInput(attrs={'autocomplete': 'one-time-code'}),
        required=False,
        max_length=MAX_TOKEN_LENGTH,
        help_text=_('Required instead of the password when no local password is set or two-factor login is enforced.'),
    )


class TrustpointUserSetPasswordForm(SetPasswordForm[TrustpointUser]):
    """Set a user's password and optionally reset their authenticator."""

    reset_otp = forms.BooleanField(
        required=False,
        initial=True,
        label=_('Reset authenticator'),
        help_text=_(
            'The user will need to set up their authenticator again when signing in. '
            'Existing recovery codes will stop working.'
        ),
    )


class TrustpointUserRoleForm(forms.ModelForm[TrustpointUser]):
    """Form for changing a user's role and optional organization."""

    class Meta:
        """Metaclass limiting the form to role and organization fields."""

        model = TrustpointUser
        fields: ClassVar = ['role', 'organization']

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Configure the organization choices and style both select widgets."""
        super().__init__(*args, **kwargs)
        organization_field = cast('forms.ModelChoiceField[OrganizationModel]', self.fields['organization'])
        organization_field.required = False
        organization_field.queryset = OrganizationModel.objects.all()
        organization_field.empty_label = _('No organization')
        for field in self.fields.values():
            field.widget.attrs['class'] = 'form-select'


class _PermissionMultipleChoiceField(forms.ModelMultipleChoiceField[Permission]):
    """Custom field that formats permission labels as ``app | model | name``."""

    def label_from_instance(self, obj: Permission) -> str:
        """Return a human-readable label for a single permission.

        Args:
            obj: The ``Permission`` instance to label.

        Returns:
            A string formatted as ``'permission name'``.
        """
        return f'{obj.name}'


class ServiceAccountCreateForm(forms.ModelForm[TrustpointUser]):
    """Create a service account with an explicit role, excluding the Admin role."""

    class Meta:
        """Limit the form to the safe account fields."""

        model = TrustpointUser
        fields = ['username', 'organization', 'role']  # noqa: RUF012
        widgets = {'role': forms.Select(attrs={'class': 'form-select'})}  # noqa: RUF012

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Offer every non-Admin role and default to the built-in Service role."""
        super().__init__(*args, **kwargs)
        self.fields['role'].queryset = (  # type: ignore[attr-defined]
            Group.objects.exclude(name=BuiltinRole.ADMIN.value).order_by('name')
        )
        self.fields['role'].label = _('Role')
        self.fields['role'].initial = BuiltinRole.get_service_group()


class GroupPermissionForm(forms.ModelForm[Group]):
    """Form for creating or editing a Django Group with permissions.

    Uses a custom ``permissions`` field that orders permissions by
    app / model and renders labels in ``app | model | name`` format.
    The dual-listbox JavaScript in the template handles the interactive
    selection UI.

    The ``grants_staff`` and ``grants_superuser`` checkboxes are stored
    on the related :class:`~users.models.GroupProfile` and control
    which Django flags users assigned to this group receive.
    """

    permissions = _PermissionMultipleChoiceField(
        queryset=Permission.objects.select_related('content_type').filter(content_type__model='apppermission'),
        required=False,
        widget=forms.SelectMultiple(attrs={'class': 'form-select', 'size': '15'}),
        label=_('Permissions'),
    )

    grants_staff = forms.BooleanField(
        required=False,
        label=_('Staff status'),
        help_text=_('Users with this role can log into the admin site.'),
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )

    grants_superuser = forms.BooleanField(
        required=False,
        label=_('Superuser status'),
        help_text=_('Users with this role have all permissions without explicitly assigning them.'),
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
    )

    class Meta:
        """Metaclass for GroupPermissionForm."""

        model = Group
        fields: ClassVar = ['name', 'permissions']
        widgets: ClassVar = {
            'name': forms.TextInput(attrs={'class': 'form-control'}),
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Pre-populate the staff/superuser checkboxes from the GroupProfile."""
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            profile: GroupProfile | None = getattr(self.instance, 'profile', None)
            if profile:
                self.fields['grants_staff'].initial = profile.grants_staff
                self.fields['grants_superuser'].initial = profile.grants_superuser

    @transaction.atomic
    def save(self, *, commit: bool = True) -> Group:  # type: ignore[override]
        """Save the Group and create or update its GroupProfile.

        Args:
            commit: Whether to persist changes to the database.

        Returns:
            The saved Group instance.
        """
        if commit and self.instance.pk:
            # New-user creation locks the profile before inserting group references.
            GroupProfile.objects.select_for_update().filter(group_id=self.instance.pk).first()
        group = super().save(commit=commit)
        if commit:
            GroupProfile.objects.update_or_create(
                group=group,
                defaults={
                    'grants_staff': self.cleaned_data['grants_staff'],
                    'grants_superuser': self.cleaned_data['grants_superuser'],
                },
            )
        return group
