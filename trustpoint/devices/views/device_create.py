# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for creating and registering new devices."""

from typing import Any

from django import forms
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.http import HttpResponse
from django.urls import reverse_lazy
from django.utils.translation import gettext_lazy
from django.views.generic.base import RedirectView, TemplateView
from django.views.generic.edit import FormView

from devices.forms import (
    NoOnboardingCreateForm,
    OnboardingCreateForm,
    OpcUaGdsPushCreateForm,
)

# noinspection PyUnresolvedReferences
from devices.models import (
    DeviceModel,
)
from management.models.audit_log import AuditLog
from trustpoint.page_context import (
    DEVICES_PAGE_CATEGORY,
    DEVICES_PAGE_DEVICES_SUBCATEGORY,
    PageContextMixin,
)
from trustpoint.views.base import UserPermissionRequiredMixin
from users.permissions import AppPermissions

DeviceWithoutDomainErrorMsg = gettext_lazy('Device does not have an associated domain.')
NamedCurveMissingForEccErrorMsg = gettext_lazy('Failed to retrieve named curve for ECC algorithm.')
ActiveTrustpointTlsServerCredentialModelMissingErrorMsg = gettext_lazy(
    'No active trustpoint TLS server credential found.'
)

# This only occurs if no domain is configured
PublicKeyInfoMissingErrorMsg = DeviceWithoutDomainErrorMsg


class AbstractCreateChooseOnboaringView(UserPermissionRequiredMixin, PageContextMixin, TemplateView):
    """Abstract view for choosing if the new device shall be onboarded or not."""

    permission_required = AppPermissions.MANAGE_DEVICES
    http_method_names = ('get',)
    template_name = 'devices/create_choose_onboarding.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the cancel url href according to the subcategory.

        Args:
            **kwargs: Keyword arguments passed to super().get_context_data.

        Returns:
            The context to use for rendering the devices page.
        """
        context = super().get_context_data(**kwargs)
        context['cancel_create_url'] = f'devices:{self.page_name}'
        context['use_onboarding_url'] = f'{self.page_category}:{self.page_name}_create_onboarding'
        context['use_no_onboarding_url'] = f'{self.page_category}:{self.page_name}_create_no_onboarding'
        context['use_opc_ua_gds_push_url'] = f'{self.page_category}:{self.page_name}_create_opc_ua_gds_push'
        context['show_opc_ua_gds_push_option'] = False  # Default: don't show GDS Push option
        return context


class DeviceCreateChooseOnboardingView(AbstractCreateChooseOnboaringView):
    """View for choosing if the new device shall be onboarded or not."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the cancel url href according to the subcategory.

        Args:
            **kwargs: Keyword arguments passed to super().get_context_data.

        Returns:
            The context to use for rendering the devices page.
        """
        context = super().get_context_data(**kwargs)
        # Enable OPC UA GDS Push option for standard devices
        context['show_opc_ua_gds_push_option'] = True
        return context


class OpcUaGdsPushCreateChooseOnboardingView(RedirectView):
    """Deprecated: Redirects to standard devices create page."""

    permanent = True
    pattern_name = 'devices:devices_create'


class AbstractCreateAddOnboardingTypeView(UserPermissionRequiredMixin, PageContextMixin, TemplateView):
    """Abstract view for choosing how new device shall be added."""

    permission_required = AppPermissions.MANAGE_DEVICES
    http_method_names = ('get',)
    template_name = 'devices/add_onboarding_type.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the cancel url href according to the subcategory.

        Args:
            **kwargs: Keyword arguments passed to super().get_context_data.

        Returns:
            The context to use for rendering the devices page.
        """
        context = super().get_context_data(**kwargs)
        context['cancel_create_url'] = f'devices:{self.page_name}'
        context['use_onboarding_url_name'] = 'pki:devid_registration-method_select'
        context['use_no_onboarding_url'] = f'{self.page_category}:{self.page_name}_create_no_onboarding'
        return context


class DeviceCreateAddOnboardingTypeView(AbstractCreateAddOnboardingTypeView):
    """View for choosing how new device shall be added."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class DeviceCreateView(UserPermissionRequiredMixin, PageContextMixin, FormView[forms.Form]):
    """Create and audit a device using the selected onboarding form."""

    permission_required = AppPermissions.MANAGE_DEVICES
    http_method_names = ('get', 'post')

    template_name = 'devices/create.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the cancel url href according to the subcategory.

        Args:
            **kwargs: Keyword arguments passed to super().get_context_data.

        Returns:
            The context to use for rendering the devices page.
        """
        context = super().get_context_data(**kwargs)
        context['cancel_create_url'] = f'{self.page_category}:{self.page_name}'
        return context

    def _save_and_audit(self, form: forms.Form, device_type: DeviceModel.DeviceType) -> bool:
        """Persist the device and its audit entry in one transaction."""
        form.actor = self.request.user  # type: ignore[attr-defined]
        try:
            with transaction.atomic():
                self.object = form.save(device_type=device_type)  # type: ignore[attr-defined]
                actor = self.request.user if self.request.user.is_authenticated else None
                AuditLog.create_entry(
                    operation_type=AuditLog.OperationType.DEVICE_ADDED,
                    target=self.object,
                    target_display=f'Device: {self.object.common_name}',
                    actor=actor,
                )
        except (ValidationError, ValueError) as exc:
            form.add_error(None, exc if isinstance(exc, ValidationError) else str(exc))
            return False
        return True

    def form_valid(self, form: forms.Form) -> HttpResponse:
        """Saves the form / creates the device model object.

        Args:
            form: The valid form.

        Returns:
            The HTTP Response to be returned.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        if not self._save_and_audit(form, DeviceModel.DeviceType.GENERIC_DEVICE):
            return self.form_invalid(form)
        return super().form_valid(form)

    def get_success_url(self) -> str:
        """Gets the success url to redirect to after successful processing of the POST data following a form submit.

        Returns:
            The success url to redirect to after successful processing of the POST data following a form submit.
        """
        return str(
            reverse_lazy(
                f'{self.page_category}:{self.page_name}_certificate_lifecycle_management', kwargs={'pk': self.object.id}
            )
        )


class AbstractCreateNoOnboardingView(DeviceCreateView):
    """Create a device without onboarding."""

    form_class = NoOnboardingCreateForm


class DeviceCreateNoOnboardingView(AbstractCreateNoOnboardingView):
    """Create form view for the devices section."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class AbstractCreateOnboardingView(DeviceCreateView):
    """Create a device with onboarding configured."""

    form_class: type[forms.Form] = OnboardingCreateForm


class DeviceCreateOnboardingView(AbstractCreateOnboardingView):
    """Create form view for the devices section."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class DeviceCreateOpcUaGdsPushView(AbstractCreateOnboardingView):
    """Create form view for OPC UA GDS Push devices in the devices section."""

    form_class = OpcUaGdsPushCreateForm
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def form_valid(self, form: forms.Form) -> HttpResponse:
        """Saves the form / creates the device model object as OPC UA GDS Push type.

        Args:
            form: The valid form.

        Returns:
            The HTTP Response to be returned.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        if not self._save_and_audit(form, DeviceModel.DeviceType.OPC_UA_GDS_PUSH):
            return self.form_invalid(form)
        return FormView.form_valid(self, form)


class OpcUaGdsPushCreateOnboardingView(RedirectView):
    """Deprecated: Redirects to standard devices OPC UA GDS Push create page."""

    permanent = True
    pattern_name = 'devices:devices_create_opc_ua_gds_push'
