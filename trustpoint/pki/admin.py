# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django admin configuration for the PKI app."""

from typing import ClassVar

from django import forms
from django.contrib import admin
from django.core.exceptions import ValidationError
from django.http import HttpRequest

from management.i18n_context import reset_current_user, set_current_user
from pki.models.issued_credential import IssuedCredentialModel, RemoteIssuedCredentialModel
from pki.services.spiffe import (
    create_spiffe_assignment,
    ensure_no_unconfirmed_shared_holder,
    update_spiffe_assignment,
)

from .models import CaModel
from .models.ca_rollover import CaRolloverModel
from .models.certificate import CertificateModel
from .models.credential import CertificateChainOrderModel, CredentialModel
from .models.devid_registration import DevIdRegistration
from .models.spiffe import SpiffeIdentityAssignmentModel


class IssuedCredentialModelAdmin(admin.ModelAdmin[IssuedCredentialModel]):
    """Registers the IssuedCredentialModelAdmin with Django Admin."""


class RemoteIssuedCredentialModelAdmin(admin.ModelAdmin[RemoteIssuedCredentialModel]):
    """Registers the RemoteIssuedCredentialModelAdmin with Django Admin."""


class DevIdRegistrationAdmin(admin.ModelAdmin[DevIdRegistration]):
    """Admin configuration for the DevIdRegistrationModel."""


class CertificateModelAdmin(admin.ModelAdmin[CertificateModel]):
    """Admin configuration for the CertificateModel."""

    def get_readonly_fields(self, _request: HttpRequest, _obj: CertificateModel | None = None) -> list[str]:
        """Sets all fields as read-only."""
        return [f.name for f in CertificateModel._meta.fields]  # noqa: SLF001


class CredentialModelAdmin(admin.ModelAdmin[CredentialModel]):
    """Admin configuration for the CredentialModel."""


class CertificateChainOrderModelAdmin(admin.ModelAdmin[CertificateChainOrderModel]):
    """Admin configuration for the CertificateChainOrderModel."""


class CaModelAdmin(admin.ModelAdmin[CaModel]):
    """Admin configuration for the CaModel."""

    fieldsets = (
        (
            'General',
            {
                'fields': (
                    'unique_name',
                    'is_active',
                    'ca_type',
                    'parent_ca',
                )
            },
        ),
        (
            'Certificates and Credentials',
            {
                'fields': (
                    'certificate',
                    'credential',
                    'chain_truststore',
                )
            },
        ),
        (
            'Remote Configuration',
            {
                'fields': (
                    'remote_host',
                    'remote_port',
                    'remote_path',
                    'est_username',
                    'onboarding_config',
                    'no_onboarding_config',
                ),
                'classes': ('collapse',),
            },
        ),
        (
            'CRL Cycle Configuration',
            {
                'fields': (
                    'crl_cycle_enabled',
                    'crl_cycle_interval_hours',
                    'last_crl_generation_started_at',
                    'auto_crl_on_revocation_enabled',
                ),
                'description': 'Configure automatic periodic CRL generation',
            },
        ),
    )

    readonly_fields = ('last_crl_generation_started_at',)


class SpiffeIdentityAssignmentAdminForm(forms.ModelForm[SpiffeIdentityAssignmentModel]):
    """Admin form that requires explicit confirmation when sharing a SPIFFE ID."""

    confirm_shared = forms.BooleanField(required=False, label='Confirm shared identity')

    class Meta:
        """Model form metadata."""

        model = SpiffeIdentityAssignmentModel
        fields: ClassVar[list[str]] = ['device', 'path', 'certificate_profile', 'enabled']

    def clean(self) -> dict[str, object]:
        """Validate shared-holder confirmation before saving."""
        cleaned_data = super().clean() or {}
        enabled = bool(cleaned_data.get('enabled'))
        path = cleaned_data.get('path')
        device = cleaned_data.get('device')
        trust_domain = (
            self.instance.trust_domain
            if self.instance.pk
            else (device.domain.unique_name if device is not None and device.domain is not None else '')
        )
        if not self.instance.pk:
            self.instance.trust_domain = trust_domain
            if device is not None and device.domain is None:
                self.add_error('device', 'Select a device that belongs to a domain.')
        if enabled and trust_domain and isinstance(path, str):
            try:
                ensure_no_unconfirmed_shared_holder(
                    trust_domain=trust_domain,
                    path=path,
                    confirm_shared=bool(cleaned_data.get('confirm_shared')),
                    exclude_pk=self.instance.pk,
                )
            except ValueError as exc:
                raise ValidationError(str(exc)) from exc
        return cleaned_data


class SpiffeIdentityAssignmentAdmin(admin.ModelAdmin[SpiffeIdentityAssignmentModel]):
    """Admin for SPIFFE assignments using the audited assignment service."""

    form = SpiffeIdentityAssignmentAdminForm
    list_display = ('spiffe_id', 'device', 'certificate_profile', 'enabled')
    list_filter = ('enabled', 'trust_domain')
    search_fields = ('device__common_name', 'path', 'trust_domain')
    readonly_fields = ('trust_domain',)

    def get_readonly_fields(
        self, _request: HttpRequest, obj: SpiffeIdentityAssignmentModel | None = None
    ) -> tuple[str, ...]:
        """Derive the trust domain from the device and keep the device fixed on update."""
        if obj is not None:
            return ('trust_domain', 'device')
        return ('trust_domain',)

    def save_model(
        self,
        request: HttpRequest,
        obj: SpiffeIdentityAssignmentModel,
        form: forms.BaseModelForm[SpiffeIdentityAssignmentModel],
        change: bool,  # noqa: FBT001 - Django admin calls save_model with positional arguments.
    ) -> None:
        """Create or update the assignment through the audited service."""
        cleaned = form.cleaned_data
        actor = request.user if request.user.is_authenticated else None
        token = set_current_user(actor)
        try:
            if change:
                updated = update_spiffe_assignment(
                    assignment=SpiffeIdentityAssignmentModel.objects.get(pk=obj.pk),
                    certificate_profile=cleaned['certificate_profile'],
                    path=cleaned['path'],
                    enabled=cleaned['enabled'],
                    confirm_shared=bool(cleaned.get('confirm_shared')),
                )
                obj.pk = updated.pk
                obj.trust_domain = updated.trust_domain
                return
            created = create_spiffe_assignment(
                device=obj.device,
                certificate_profile=cleaned['certificate_profile'],
                path=cleaned['path'],
                enabled=cleaned['enabled'],
                confirm_shared=bool(cleaned.get('confirm_shared')),
            )
        finally:
            reset_current_user(token)
        obj.pk = created.pk
        obj.trust_domain = created.trust_domain


admin.site.register(CertificateModel, CertificateModelAdmin)
admin.site.register(CredentialModel, CredentialModelAdmin)
admin.site.register(CertificateChainOrderModel, CertificateChainOrderModelAdmin)
admin.site.register(CaModel, CaModelAdmin)
admin.site.register(DevIdRegistration, DevIdRegistrationAdmin)
admin.site.register(IssuedCredentialModel, IssuedCredentialModelAdmin)
admin.site.register(RemoteIssuedCredentialModel, RemoteIssuedCredentialModelAdmin)
admin.site.register(SpiffeIdentityAssignmentModel, SpiffeIdentityAssignmentAdmin)


@admin.register(CaRolloverModel)
class CaRolloverAdmin(admin.ModelAdmin[CaRolloverModel]):
    """Admin configuration for the CaRolloverModel."""

    list_display = ('old_issuing_ca', 'new_issuing_ca', 'state', 'strategy_type', 'planned_at', 'initiated_by')
    list_filter = ('state', 'strategy_type')
    readonly_fields = ('planned_at', 'started_at', 'completed_at')
    search_fields = ('old_issuing_ca__unique_name', 'new_issuing_ca__unique_name', 'notes')
