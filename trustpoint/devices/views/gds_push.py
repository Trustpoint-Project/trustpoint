# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for OPC UA GDS Push certificate distribution."""

import asyncio
import io
import logging
import time
import zipfile
from typing import Any, cast

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django.conf import settings
from django.contrib import messages
from django.db import transaction
from django.http import FileResponse, Http404, HttpResponse, HttpResponseRedirect
from django.http.request import HttpRequest
from django.urls import reverse
from django.utils.translation import gettext, gettext_lazy
from django.views.generic.detail import DetailView
from django_q.tasks import async_task

# noinspection PyUnresolvedReferences
from devices.forms import (
    GdsPushCertificateMappingForm,
    GdsPushGroupProfileOverrideForm,
)
from devices.models import (
    DeviceModel,
    GdsPushCertificateMapping,
)
from onboarding.models import (
    OnboardingProtocol,
)
from pki.models import IssuedCredentialModel, TruststoreModel
from pki.models.ca import CaModel
from trustpoint.page_context import (
    DEVICES_PAGE_CATEGORY,
    DEVICES_PAGE_DEVICES_SUBCATEGORY,
    PageContextMixin,
)
from trustpoint.views.base import UserPermissionRequiredMixin
from users.permissions import AppPermissions

logger = logging.getLogger(__name__)

DeviceWithoutDomainErrorMsg = gettext_lazy('Device does not have an associated domain.')
NamedCurveMissingForEccErrorMsg = gettext_lazy('Failed to retrieve named curve for ECC algorithm.')
ActiveTrustpointTlsServerCredentialModelMissingErrorMsg = gettext_lazy(
    'No active trustpoint TLS server credential found.'
)

# This only occurs if no domain is configured
PublicKeyInfoMissingErrorMsg = DeviceWithoutDomainErrorMsg


PREVIEW_VALIDITY_SECONDS = 15 * 60


class GdsPushDeviceMixin:
    """Restrict a GDS Push view to OPC UA GDS Push devices."""

    def get_object(self, queryset: Any = None) -> DeviceModel:
        """Return the device or raise 404 when it is not an OPC UA GDS Push device."""
        device = super().get_object(queryset)  # type: ignore[misc]
        if device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
            raise Http404(gettext_lazy('Device is not configured for OPC UA GDS Push.'))
        return cast('DeviceModel', device)


def _help_page_url(device_pk: int, *, app_certificate: bool) -> str:
    """Return the URL of the GDS Push help page selected by the caller."""
    name = (
        'devices:devices_onboarding_clm_issue_application_credential_opc_ua_gds_push_domain_credential'
        if app_certificate
        else 'devices:devices_onboarding_truststore_associated_help'
    )
    return reverse(name, kwargs={'pk': device_pk})


def _help_page_redirect(
    request: HttpRequest,
    device_pk: int,
    *,
    app_certificate: bool | None = None,
) -> HttpResponseRedirect:
    """Return to the help page the action was started from."""
    if app_certificate is None:
        app_certificate = 'issue-application-credential' in request.META.get('HTTP_REFERER', '')
    return HttpResponseRedirect(_help_page_url(device_pk, app_certificate=app_certificate))


class GdsPushOperationMixin(UserPermissionRequiredMixin):
    """Require the dedicated GDS Push permission in addition to the view permission."""

    def has_permission(self) -> bool:
        """Require both the view permission and ``manage_gds_push``."""
        return super().has_permission() and bool(self.request.user.has_perm(AppPermissions.MANAGE_GDS_PUSH))


def _run_task_now(request: HttpRequest, task: Any, device_id: int, *, action: str) -> None:
    """Run a GDS Push task in the request and report its result and duration."""
    started = time.monotonic()
    try:
        success, message = task(device_id, request.user.pk)
    except Exception:
        logger.exception('Unexpected error during an immediate GDS Push action')
        messages.error(request, gettext('%(action)s failed because of an unexpected error.') % {'action': action})
        return

    duration = time.monotonic() - started
    if success:
        messages.success(
            request,
            gettext('%(action)s completed in %(seconds).1f seconds. %(message)s')
            % {'action': action, 'seconds': duration, 'message': message},
        )
    else:
        messages.error(
            request,
            gettext('%(action)s failed after %(seconds).1f seconds. %(message)s')
            % {'action': action, 'seconds': duration, 'message': message},
        )


def _queue_task(request: HttpRequest, task_path: str, device_id: int, *, action: str) -> None:
    """Queue a GDS Push task and explain how to run it immediately."""
    async_task(task_path, device_id, request.user.pk, timeout=settings.GDS_PUSH_TASK_TIMEOUT_SECONDS)
    messages.info(
        request,
        gettext(
            '%(action)s queued. It runs in the background; use Run Now to execute immediately. '
            'Refresh this page to see the result and duration in the Last Operation section.'
        )
        % {'action': action},
    )


class OpcUaGdsPushUpdateTrustlistView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """View to update the trustlist on an OPC UA GDS Push device."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle the POST request to update the trustlist.

        Args:
            request: The Django request object.
            _args: Positional arguments are discarded.
            kwargs: Keyword arguments are passed to get_object().

        Returns:
            HttpResponse redirecting back to the help page.
        """
        self.object = self.get_object()
        action = gettext('Trustlist update')

        if request.POST.get('run_now') == '1':
            from devices.tasks import update_gds_push_trustlist  # noqa: PLC0415

            _run_task_now(request, update_gds_push_trustlist, self.object.pk, action=action)
            return self._redirect_to_help_page()

        _queue_task(request, 'devices.tasks.update_gds_push_trustlist', self.object.pk, action=action)
        return self._redirect_to_help_page()

    def _redirect_to_help_page(self) -> HttpResponseRedirect:
        """Redirect back to the help page the action was started from."""
        return _help_page_redirect(self.request, self.object.pk)


class OpcUaGdsPushRefreshInventoryView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Queue a read of the certificate inventory from an OPC UA GDS Push device."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Read the inventory now or queue it, then return to the help page."""
        self.object = self.get_object()
        action = gettext('Certificate inventory refresh')

        if request.POST.get('run_now') == '1':
            from devices.tasks import refresh_gds_push_certificate_inventory  # noqa: PLC0415

            _run_task_now(request, refresh_gds_push_certificate_inventory, self.object.pk, action=action)
            return _help_page_redirect(request, self.object.pk)

        _queue_task(request, 'devices.tasks.refresh_gds_push_certificate_inventory', self.object.pk, action=action)
        return _help_page_redirect(request, self.object.pk)


class OpcUaGdsPushApplicationCredentialMappingsView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Configure Application Credential mappings to OPC UA certificate groups and types."""

    http_method_names = ('get', 'post')
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY
    template_name = 'devices/gds_push_certificate_mappings.html'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add mappings, forms and discovery state."""
        context = super().get_context_data(**kwargs)
        device = self.object
        mappings = list(
            device.gds_push_certificate_mappings.select_related(
                'issued_credential', 'profile_override', 'last_issued_credential'
            ).order_by('certificate_group_name', 'certificate_type_name')
        )
        context['mappings'] = mappings
        mapped_slots = {
            (str(mapping.certificate_group_id), str(mapping.certificate_type_id))
            for mapping in mappings
            if mapping.enabled
        }
        disabled_slots = {
            (str(mapping.certificate_group_id), str(mapping.certificate_type_id))
            for mapping in mappings
            if not mapping.enabled
        }
        context['mapping_form'] = GdsPushCertificateMappingForm(device=device)
        context['group_profile_form'] = GdsPushGroupProfileOverrideForm(device=device)
        discovered_groups = getattr(device.opc_ua_gds_push_config, 'opc_gds_push_certificate_groups', []) or []
        context['discovered_groups'] = discovered_groups
        group_rows = []
        for group in discovered_groups:
            group_id = str(group.get('node_id', ''))
            managed_type_id = str(group.get('managed_type_id', ''))
            for cert_type in group.get('certificate_types', []) or []:
                type_id = str(cert_type.get('id', ''))
                group_rows.append(
                    {
                        'group_name': str(group.get('name', '')),
                        'type_name': str(cert_type.get('name', '')),
                        'identifier': cert_type.get('identifier'),
                        'default_profile': str(cert_type.get('default_profile') or ''),
                        'is_application': bool(group.get('is_application')),
                        'is_managed': bool(group.get('is_application')) and type_id == managed_type_id,
                        'is_mapped': (group_id, type_id) in mapped_slots,
                        'is_mapping_disabled': (group_id, type_id) in disabled_slots,
                    }
                )
        context['discovered_group_rows'] = group_rows
        return context

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:  # noqa: ARG002
        """Render the mapping configuration page."""
        self.object = self.get_object()
        return self.render_to_response(self.get_context_data(object=self.object))

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:  # noqa: C901, PLR0912
        """Discover groups, save/delete a mapping, or save a group profile default."""
        self.object = self.get_object()
        redirect_url = reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': self.object.pk})
        action = request.POST.get('action', '')
        posted_mapping_id = request.POST.get('mapping_id')
        if posted_mapping_id and not posted_mapping_id.isdigit():
            messages.error(request, gettext_lazy('Invalid mapping identifier.'))
            return HttpResponseRedirect(redirect_url)

        if action == 'discover_groups':
            from devices.tasks import refresh_gds_push_certificate_groups  # noqa: PLC0415

            _run_task_now(
                request,
                refresh_gds_push_certificate_groups,
                self.object.pk,
                action=gettext('Certificate group discovery'),
            )
            return HttpResponseRedirect(redirect_url)

        if action == 'delete_mapping':
            mapping_id = request.POST.get('mapping_id')
            if mapping_id:
                GdsPushCertificateMapping.objects.filter(pk=mapping_id, device=self.object).delete()
            messages.success(request, gettext_lazy('Application Credential mapping removed.'))
            return HttpResponseRedirect(redirect_url)

        if action == 'save_group_profile':
            group_form = GdsPushGroupProfileOverrideForm(request.POST, device=self.object)
            if group_form.is_valid():
                config = self.object.opc_ua_gds_push_config
                overrides = dict(config.opc_gds_push_group_profile_overrides or {})
                group_id = str(group_form.cleaned_data['certificate_group'])
                profile = group_form.cleaned_data.get('profile')
                if profile is None:
                    overrides.pop(group_id, None)
                else:
                    overrides[group_id] = profile.unique_name
                config.opc_gds_push_group_profile_overrides = overrides
                config.save(update_fields=['opc_gds_push_group_profile_overrides'])
                messages.success(request, gettext_lazy('Group certificate profile default saved.'))
            else:
                messages.error(request, gettext_lazy('The group profile selection is invalid.'))
            return HttpResponseRedirect(redirect_url)

        mapping_id = request.POST.get('mapping_id')
        instance = (
            GdsPushCertificateMapping.objects.filter(pk=mapping_id, device=self.object).first() if mapping_id else None
        )
        mapping_form = GdsPushCertificateMappingForm(
            request.POST,
            instance=instance,
            device=self.object,
        )
        if mapping_form.is_valid():
            try:
                mapping_form.save()
            except Exception as e:  # noqa: BLE001
                messages.error(request, str(e))
            else:
                messages.success(request, gettext_lazy('Application Credential mapping saved.'))
        else:
            messages.error(request, gettext_lazy('The Application Credential mapping is invalid.'))
            for errors in mapping_form.errors.values():
                for error in errors:
                    messages.error(request, str(error))
        return HttpResponseRedirect(redirect_url)


class OpcUaGdsPushMappedCredentialsUpdateView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Queue issuance, renewal and verification of mapped Application Credentials."""

    http_method_names = ('post',)
    permission_required = AppPermissions.ISSUE_CERTIFICATES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Queue the mapped credential update and return to the mapping page."""
        self.object = self.get_object()
        async_task(
            'devices.tasks.update_gds_push_mapped_credentials',
            self.object.pk,
            request.user.pk,
            timeout=settings.GDS_PUSH_TASK_TIMEOUT_SECONDS,
        )
        messages.info(request, gettext_lazy('Mapped Application Credential update queued.'))
        return HttpResponseRedirect(
            reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': self.object.pk})
        )


class OpcUaGdsPushUpdateServerCertificateView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """View to update the server certificate on an OPC UA GDS Push device."""

    http_method_names = ('post',)
    permission_required = AppPermissions.ISSUE_CERTIFICATES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle the POST request to update the server certificate.

        Args:
            request: The Django request object.
            _args: Positional arguments are discarded.
            kwargs: Keyword arguments are passed to get_object().

        Returns:
            HttpResponse redirecting back to the help page.
        """
        self.object = self.get_object()
        action = gettext('Server certificate update')

        if request.POST.get('run_now') == '1':
            from devices.tasks import update_gds_push_server_certificate  # noqa: PLC0415

            _run_task_now(request, update_gds_push_server_certificate, self.object.pk, action=action)
            return self._redirect_to_help_page()

        _queue_task(request, 'devices.tasks.update_gds_push_server_certificate', self.object.pk, action=action)
        return self._redirect_to_help_page()

    def _redirect_to_help_page(self) -> HttpResponseRedirect:
        """Redirect to the help page after confirming or directly submitting the update."""
        app_certificate = True if self.request.POST.get('return_to') == 'app_certificate' else None
        return _help_page_redirect(self.request, self.object.pk, app_certificate=app_certificate)


class OpcUaGdsPushUpdateServerCertificateConfirmView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Confirm replacing the active OPC UA server certificate."""

    http_method_names = ('get',)
    permission_required = AppPermissions.ISSUE_CERTIFICATES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY
    template_name = 'devices/gds_push_update_certificate_confirm.html'


class OpcUaGdsPushCertRenewalSettingsView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """View to save the periodic server certificate and trustlist renewal settings for an OPC UA GDS Push device."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:  # noqa: C901
        """Handle the POST request to update the renewal settings.

        Args:
            request: The Django request object.
            _args: Positional arguments are discarded.
            _kwargs: Keyword arguments are discarded.

        Returns:
            HttpResponse redirecting back to the help page.
        """
        self.object = self.get_object()

        enable = request.POST.get('opc_gds_push_enable_periodic_update') == 'on'
        regenerate_server_key = request.POST.get('opc_gds_push_regenerate_server_key') == 'on'
        require_crls = request.POST.get('opc_gds_push_require_crls') == 'on'
        interval_raw = request.POST.get('opc_gds_push_renewal_interval', '')
        max_entries_raw = request.POST.get('opc_gds_push_max_trustlist_entries', '0')
        max_element_raw = request.POST.get('opc_gds_push_max_trustlist_element_size', '0')
        threshold_raw = request.POST.get('opc_gds_push_renewal_threshold_days', '30')
        server_validation = request.POST.get('opc_gds_push_server_validation', 'pinned')
        if server_validation not in {'pinned', 'ca'}:
            server_validation = 'pinned'
        additional_trust_store_raw = request.POST.get('opc_gds_push_additional_trust_store', '')

        try:
            interval = int(interval_raw)
            max_entries = int(max_entries_raw or 0)
            max_element_size = int(max_element_raw or 0)
            threshold_days = int(threshold_raw or 0)
            if interval < 1 or max_entries < 0 or max_element_size < 0 or threshold_days < 0:
                err_msg = 'Interval must be at least 1 and limits must not be negative.'
                raise ValueError(err_msg)  # noqa: TRY301
            additional_trust_store = (
                TruststoreModel.objects.get(pk=int(additional_trust_store_raw)) if additional_trust_store_raw else None
            )
            if additional_trust_store is not None:
                if additional_trust_store.intended_usage != TruststoreModel.IntendedUsage.OPC_UA_GDS_PUSH:
                    err_msg = 'Additional trust material must be an OPC UA GDS Push truststore.'
                    raise ValueError(err_msg)  # noqa: TRY301
                if additional_trust_store.pk == self.object.opc_ua_gds_push_config.opc_trust_store_id:
                    err_msg = 'Additional trust material must differ from the server authentication truststore.'
                    raise ValueError(err_msg)  # noqa: TRY301
        except (ValueError, TypeError, TruststoreModel.DoesNotExist):
            messages.error(
                request,
                gettext_lazy('Invalid renewal interval, trust-list limit or additional truststore selection.'),
            )
            return self._redirect_to_help_page()

        config = self.object.opc_ua_gds_push_config
        updates: dict[str, Any] = {
            'opc_gds_push_enable_periodic_update': enable,
            'opc_gds_push_renewal_interval': interval,
            'opc_gds_push_regenerate_server_key': regenerate_server_key,
            'opc_gds_push_require_crls': require_crls,
            'opc_gds_push_max_trustlist_entries': max_entries,
            'opc_gds_push_max_trustlist_element_size': max_element_size,
            'opc_gds_push_renewal_threshold_days': threshold_days,
            'opc_gds_push_server_validation': server_validation,
        }
        changed = [name for name, value in updates.items() if getattr(config, name) != value]
        for name, value in updates.items():
            setattr(config, name, value)
        if config.opc_gds_push_additional_trust_store_id != (
            additional_trust_store.pk if additional_trust_store else None
        ):
            config.opc_gds_push_additional_trust_store = additional_trust_store
            changed.append('opc_gds_push_additional_trust_store')
        if changed:
            config.save(update_fields=changed)

        if enable:
            messages.success(
                request,
                gettext_lazy('Periodic server certificate and trustlist renewal enabled (every %(interval)s hour(s)).')
                % {'interval': interval},
            )
        else:
            messages.success(request, gettext_lazy('Periodic server certificate and trustlist renewal disabled.'))

        return self._redirect_to_help_page()

    def _redirect_to_help_page(self) -> HttpResponseRedirect:
        """Redirect back to the help page the settings were saved from."""
        return _help_page_redirect(self.request, self.object.pk)


class OpcUaGdsPushDomainCredentialRenewalSettingsView(
    GdsPushDeviceMixin,
    GdsPushOperationMixin,
    PageContextMixin,
    DetailView[DeviceModel],
):
    """Save the independent periodic GDS Push domain credential renewal settings."""

    permission_required = AppPermissions.MANAGE_DEVICES

    http_method_names = ('post',)
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    @transaction.atomic
    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Validate the interval and schedule or cancel renewal on the onboarding page."""
        self.object = self.get_object(queryset=self.get_queryset().select_for_update())
        if (
            self.object.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH
            or not self.object.onboarding_config
            or self.object.onboarding_config.onboarding_protocol != OnboardingProtocol.OPC_GDS_PUSH
        ):
            raise Http404(gettext_lazy('Device is not configured for OPC UA GDS Push onboarding.'))
        redirect = _help_page_redirect(request, self.object.pk)
        enabled = request.POST.get('opc_gds_push_enable_domain_credential_renewal') == 'on'
        try:
            interval = int(request.POST.get('opc_gds_push_domain_credential_renewal_interval', ''))
            if interval < 1:
                message = 'Interval must be at least 1.'
                raise ValueError(message)  # noqa: TRY301
        except (ValueError, TypeError):
            messages.error(request, gettext_lazy('Invalid renewal interval. Please enter a positive integer (hours).'))
            return redirect
        if enabled and (
            self.object.domain is None
            or not self.object.issued_credentials.filter(
                domain=self.object.domain,
                issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
                credential__certificate__isnull=False,
                credential__certificate__revoked_certificate__isnull=True,
            ).exists()
        ):
            messages.error(
                request, gettext_lazy('Issue an initial domain credential before enabling periodic renewal.')
            )
            return redirect
        config = self.object.opc_ua_gds_push_config
        updates = {
            'opc_gds_push_enable_domain_credential_renewal': enabled,
            'opc_gds_push_domain_credential_renewal_interval': interval,
        }
        changed = [name for name, value in updates.items() if getattr(config, name) != value]
        for name, value in updates.items():
            setattr(config, name, value)
        if changed:
            config.save(update_fields=changed)
        if enabled:
            messages.success(
                request,
                gettext_lazy('Periodic domain credential renewal enabled (every %(interval)s hour(s)).')
                % {'interval': interval},
            )
        else:
            messages.success(request, gettext_lazy('Periodic domain credential renewal disabled.'))
        return redirect


class OpcUaGdsPushTrustlistModeView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Switch between managed and authoritative TrustList modes."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Apply managed mode or redirect to the authoritative-mode preview."""
        self.object = self.get_object()
        mode = request.POST.get('mode')
        if mode == 'authoritative':
            preview_url = reverse('devices:devices_trustlist_authoritative_preview', kwargs={'pk': self.object.pk})
            if 'issue-application-credential' in request.META.get('HTTP_REFERER', ''):
                preview_url += '?page=app_certificate'
            return HttpResponseRedirect(preview_url)
        if mode == 'managed':
            config = self.object.opc_ua_gds_push_config
            config.opc_gds_push_trustlist_mode = 'managed'
            config.save(update_fields=['opc_gds_push_trustlist_mode'])
            messages.success(request, gettext_lazy('Trust-list management switched to managed mode.'))
        return _help_page_redirect(request, self.object.pk)


class OpcUaGdsPushTrustlistAuthoritativePreviewView(
    GdsPushDeviceMixin, GdsPushOperationMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Preview and confirm switching a device to authoritative TrustList mode."""

    http_method_names = ('get', 'post')
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    page_category = DEVICES_PAGE_CATEGORY
    template_name = 'devices/trustlist_authoritative_preview.html'

    def get(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Render the entries that authoritative mode would remove."""
        self.object = self.get_object()
        app_certificate = request.GET.get('page') == 'app_certificate' or (
            'issue-application-credential' in request.META.get('HTTP_REFERER', '')
        )
        request.session[f'gds_push_preview_page_{self.object.pk}'] = (
            'app_certificate' if app_certificate else 'onboarding'
        )
        from request.gds_push import GdsPushService  # noqa: PLC0415 - keep optional asyncua out of startup.

        success, message, removals = asyncio.run(GdsPushService(device=self.object).preview_authoritative_trustlist())
        if not success:
            messages.error(request, message)
            return HttpResponseRedirect(_help_page_url(self.object.pk, app_certificate=app_certificate))
        request.session[f'gds_push_authoritative_preview_{self.object.pk}'] = time.time()
        return self.render_to_response(
            self.get_context_data(
                message=message,
                removals=removals,
                is_authoritative=self.object.opc_ua_gds_push_config.opc_gds_push_trustlist_mode == 'authoritative',
                cancel_url=_help_page_url(self.object.pk, app_certificate=app_certificate),
            )
        )

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Confirm authoritative mode after the preview."""
        self.object = self.get_object()
        preview_key = f'gds_push_authoritative_preview_{self.object.pk}'
        preview_at = request.session.get(preview_key)
        preview_valid = isinstance(preview_at, (int, float)) and time.time() - preview_at < PREVIEW_VALIDITY_SECONDS
        if request.POST.get('confirm') != 'yes' or not preview_valid:
            return self.get(request)
        request.session.pop(preview_key, None)
        page = request.session.pop(f'gds_push_preview_page_{self.object.pk}', 'onboarding')
        config = self.object.opc_ua_gds_push_config
        config.opc_gds_push_trustlist_mode = 'authoritative'
        config.save(update_fields=['opc_gds_push_trustlist_mode'])
        messages.success(
            request,
            gettext_lazy('Trust-list management switched to authoritative mode; the next update replaces the lists.'),
        )
        return HttpResponseRedirect(_help_page_url(self.object.pk, app_certificate=page == 'app_certificate'))


class TrustBundleDownloadView(UserPermissionRequiredMixin, PageContextMixin, DetailView[CaModel]):
    """View to download the trust bundle (CA certificates and CRLs) for a given Issuing CA."""

    http_method_names = ('get',)
    model = CaModel
    permission_required = AppPermissions.VIEW_HELP_PAGES

    def _collect_ca_chain_data(self, ca_chain: list[CaModel]) -> dict[str, bytes]:
        """Collect certificate and CRL data from CA chain.

        Args:
            ca_chain: List of CA models in the chain.

        Returns:
            Dictionary mapping filenames to file data (bytes).
        """
        data_to_archive: dict[str, bytes] = {}

        for ca in ca_chain:
            try:
                if not ca.ca_certificate_model:
                    continue
                cert_der = ca.ca_certificate_model.get_certificate_serializer().as_der()
                if cert_der is None:
                    continue

                safe_name = ''.join(c if c.isalnum() or c in '._-' else '_' for c in ca.unique_name)
                cert_filename = f'{safe_name}.der'
                data_to_archive[cert_filename] = cert_der

                if ca.crl_pem:
                    try:
                        crl_crypto = x509.load_pem_x509_crl(ca.crl_pem.encode())
                        crl_der = crl_crypto.public_bytes(serialization.Encoding.DER)
                        crl_filename = f'{safe_name}.crl'
                        data_to_archive[crl_filename] = crl_der
                    except (ValueError, TypeError):
                        pass
            except (ValueError, TypeError, AttributeError):
                continue

        return data_to_archive

    def _create_trust_bundle_zip(self, data_to_archive: dict[str, bytes]) -> bytes:
        """Create a ZIP file containing trust bundle data.

        Args:
            data_to_archive: Dictionary mapping filenames to file data.

        Returns:
            The ZIP file as bytes.

        Raises:
            Http404: If no data or ZIP creation fails.
        """
        if not data_to_archive:
            msg = 'No certificates found in truststore.'
            raise Http404(msg)

        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
            for filename, data in data_to_archive.items():
                zip_file.writestr(filename, data)
        zip_data = zip_buffer.getvalue()

        if not zip_data or len(zip_data) == 0:
            msg = f'Failed to create ZIP file. Found {len(data_to_archive)} files to archive.'
            raise Http404(msg)

        return zip_data

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:  # noqa: ARG002
        """Handle the GET request to download the trust bundle.

        Args:
            request: The Django request object.
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.

        Returns:
            FileResponse with the trust bundle zip file.
        """
        self.object = self.get_object()
        issuing_ca = self.object

        try:
            ca_chain = issuing_ca.get_ca_chain_from_truststore()
        except ValueError as e:
            msg = f'Invalid truststore configuration: {e}'
            raise Http404(msg) from e

        data_to_archive = self._collect_ca_chain_data(ca_chain)
        zip_data = self._create_trust_bundle_zip(data_to_archive)

        response = FileResponse(
            io.BytesIO(zip_data),
            content_type='application/zip',
            as_attachment=True,
            filename=f'trustpoint-{self.object.unique_name}-trust-bundle.zip',
        )

        return cast('HttpResponse', response)
