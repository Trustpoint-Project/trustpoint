# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for device and certificate deletion."""

from typing import Any

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import ProtectedError, QuerySet
from django.http import HttpResponse
from django.http.request import HttpRequest
from django.shortcuts import redirect
from django.utils.translation import gettext_lazy
from django.views.generic.list import ListView

from agents.models import TrustpointAgent
from devices.forms import (
    DeleteDevicesForm,
)

# noinspection PyUnresolvedReferences
from devices.models import (
    DeviceModel,
)
from devices.views.mixins import DeviceBulkSelectionMixin
from management.models.audit_log import AuditLog
from trustpoint.page_context import (
    DEVICES_PAGE_AGENTS_SUBCATEGORY,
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


class AbstractBulkDeleteView(
    UserPermissionRequiredMixin, DeviceBulkSelectionMixin, PageContextMixin, ListView[DeviceModel]
):
    """View to confirm the deletion of multiple Devices."""

    permission_required = AppPermissions.MANAGE_DEVICES
    selection_required_message = gettext_lazy('Please select the devices you would like to delete.')

    model = DeviceModel
    template_name = 'devices/confirm_delete.html'
    context_object_name = 'devices'

    missing: str = ''
    pks: str = ''
    queryset: QuerySet[DeviceModel]
    form_class = DeleteDevicesForm

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    @property
    def success_redirect_url(self) -> str:
        """Returns the URL name to redirect to after a successful deletion."""
        return 'devices:devices'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the primary keys to the context.

        Args:
            kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data.
        """
        context = super().get_context_data(**kwargs)
        context['pks'] = self.pks
        context['delete_form'] = self.form_class(initial={'pks': self.pks})
        context['device_delete_url'] = f'{self.page_category}:{self.page_name}_device_delete'
        return context

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """HTTP GET processing.

        Args:
            request: The Django request object.
            *args: Positional arguments passed to super().get().
            **kwargs: Keyword arguments passed to super().get().

        Returns:
            The device deletion view or a redirect to the devices view if one or more pks were not found.
        """
        redirect_name = self._set_queryset(request)
        if redirect_name:
            return redirect(redirect_name)
        messages.warning(
            request,
            gettext_lazy(
                'This operation will revoke all locally issued certificates associated with the selected devices.'
            ),
        )
        return super().get(request, *args, **kwargs)

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """HTTP POST processing which will try to delete all requested DeviceModel records.

        Args:
            request: The Django request object.
            *_args: Positional arguments are discarded.
            **_kwargs: Keyword arguments are discarded.

        Returns:
            Redirect to the devices summary.
        """
        delete_form = self.form_class(self.request.POST)
        if delete_form.is_valid():
            self.pks = delete_form.cleaned_data['pks']
            redirect_name = self._set_queryset(request)
            if redirect_name:
                return redirect(redirect_name)

        remote_devices = self.remote_credential_device_names()
        if remote_devices:
            messages.error(
                request,
                gettext_lazy('Cannot delete devices with remote RA credentials: %(devices)s.')
                % {'devices': ', '.join(remote_devices)},
            )
            return redirect(self.success_redirect_url)

        deleted_count = 0
        try:
            with transaction.atomic():
                devices_to_delete = list(self.queryset.select_for_update(of=('self',)))
                deleted_count = len(devices_to_delete)
                TrustpointAgent.objects.filter(device__in=self.queryset).delete()
                self.queryset.delete()
                actor = request.user if request.user.is_authenticated else None
                for device in devices_to_delete:
                    AuditLog.create_entry(
                        operation_type=AuditLog.OperationType.DEVICE_DELETED,
                        target=device,
                        target_display=f'Device: {device.common_name}',
                        actor=actor,
                    )
            success_msg_template = gettext_lazy(
                'Successfully deleted {count} devices. All corresponding locally issued certificates have been revoked.'
            )
            success_msg = success_msg_template.format(count=deleted_count)
            messages.success(request, success_msg)
        except ProtectedError:
            self.logger.exception('Failed to delete DeviceModel records because they are still referenced.')
            messages.error(
                request,
                gettext_lazy(
                    'Failed to delete the selected devices because they are still referenced by other objects.'
                ),
            )
        except ValidationError as exc:
            self.logger.exception('Failed to delete DeviceModel records.')
            messages.error(
                request,
                gettext_lazy('Failed to delete the selected devices: %(error)s') % {'error': str(exc)},
            )
        except Exception:
            err_msg = 'Failed to delete DeviceModel records.'
            self.logger.exception(err_msg)
            messages.error(
                request, gettext_lazy('Failed to delete DeviceModel records. See logs for more information.')
            )

        return redirect(self.success_redirect_url)


class DeviceBulkDeleteView(AbstractBulkDeleteView):
    """abc."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class OpcUaGdsPushBulkDeleteView(AbstractBulkDeleteView):
    """abc."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class AgentsBulkDeleteView(AbstractBulkDeleteView):
    """Bulk delete view for agent devices — redirects back to the agents list on success."""

    page_name = DEVICES_PAGE_AGENTS_SUBCATEGORY

    @property
    def success_redirect_url(self) -> str:
        """Returns the agents list URL to redirect to after a successful deletion."""
        return f'{DEVICES_PAGE_CATEGORY}:{DEVICES_PAGE_AGENTS_SUBCATEGORY}'
