# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for the network discovery dashboard and port management."""

from typing import Any

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import connection, transaction
from django.db.models import Q
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.shortcuts import get_object_or_404, redirect, render
from django.views import View

from pki.models import CertificateModel
from shared.exports import stream_csv_response
from trustpoint.settings import UIConfig
from trustpoint.views.base import ContextDataMixin, UserPermissionRequiredMixin
from users.permissions import AppPermissions

from .models import DiscoveredDevice, DiscoveryPort, DiscoveryScan
from .services import ScanManager

SELF_SIGNED_ENDPOINT = Q(ssl_info__has_self_signed_endpoint=True) | Q(
    ssl_info__endpoints__isnull=True, certificate_record__is_self_signed=True
)


class DiscoveryContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the Discovery pages."""

    context_page_category = 'tools'
    context_page_name = 'discovery'


class DeviceListView(UserPermissionRequiredMixin, DiscoveryContextMixin, View):
    """Display the asset discovery dashboard with scan results and port config."""

    http_method_names = ('get',)
    permission_required = AppPermissions.MANAGE_CERTIFICATE_DISCOVERY

    def _apply_filters(self, queryset: Any, request: HttpRequest) -> tuple[Any, bool]:  # noqa: C901
        """Apply filters to the device queryset and return filtered queryset and active status."""
        filters_active = False
        ip_address = request.GET.get('ip_address', '').strip()
        hostname = request.GET.get('hostname', '').strip()
        ssl_status = request.GET.get('ssl_status', '').strip()
        port = request.GET.get('port', '').strip()

        if ip_address:
            queryset = queryset.filter(ip_address__icontains=ip_address)
            filters_active = True

        if hostname:
            queryset = queryset.filter(hostname__icontains=hostname)
            filters_active = True

        if ssl_status:
            if ssl_status == 'self_signed':
                queryset = queryset.filter(SELF_SIGNED_ENDPOINT)
            elif ssl_status == 'pki_linked':
                queryset = queryset.filter(certificate_record__isnull=False).exclude(SELF_SIGNED_ENDPOINT)
            elif ssl_status == 'none':
                queryset = queryset.filter(certificate_record__isnull=True)
            filters_active = True

        if port:
            try:
                port_num = int(port)
            except (ValueError, TypeError):
                pass
            else:
                if connection.features.supports_json_field_contains:
                    queryset = queryset.filter(open_ports__contains=[port_num])
                else:
                    matching_ids = [
                        pk
                        for pk, ports in queryset.values_list('pk', 'open_ports').iterator()
                        if port_num in (ports or [])
                    ]
                    queryset = queryset.filter(pk__in=matching_ids)
                filters_active = True

        return queryset, filters_active

    def get(self, request: HttpRequest) -> HttpResponse:
        """Render the discovery dashboard."""
        all_devs = DiscoveredDevice.objects.select_related('certificate_record').order_by('-last_seen')

        # Apply filters
        all_devs, filters_active = self._apply_filters(all_devs, request)

        all_ports = DiscoveryPort.objects.all().order_by('port_number')

        ot_ports = list(
            DiscoveryPort.objects.filter(
                Q(description__icontains='OPC') | Q(description__icontains='MQTT')
            ).values_list('port_number', flat=True)
        )
        industrial_filter = Q()
        for port_number in ot_ports:
            industrial_filter |= Q(open_ports__contains=[port_number])
        if ot_ports and connection.features.supports_json_field_contains:
            industrial = all_devs.filter(industrial_filter).distinct().count()
        elif ot_ports:
            # SQLite only: JSON membership is not queryable, so keep the old scan.
            industrial = sum(
                1
                for open_ports in all_devs.values_list('open_ports', flat=True)
                if any(port_number in open_ports for port_number in ot_ports)
            )
        else:
            industrial = 0
        stats = {
            'total': all_devs.count(),
            'risks': all_devs.filter(SELF_SIGNED_ENDPOINT).count(),
            'industrial': industrial,
        }

        paginator = Paginator(all_devs, UIConfig.paginate_by)
        page_obj = paginator.get_page(request.GET.get('page'))
        state = ScanManager.get_state()
        context = self.get_context_data(
            devices=page_obj.object_list,
            page_obj=page_obj,
            is_paginated=page_obj.has_other_pages(),
            scan_ports=all_ports,
            scan_running=state['scan_running'],
            stop_pending=state['stop_pending'],
            stats=stats,
            start_ip=state['start_ip'],
            end_ip=state['end_ip'],
            scan_outcome=state['outcome'],
            failed_hosts=state['failed_hosts'],
            filters_active=filters_active,
        )

        return render(
            request,
            'discovery/device_list.html',
            context,
        )


class StartScanView(View):
    """Initialize and start a background network scan."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest) -> HttpResponse:
        """Queue a background scan when no scan is running."""
        if not request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_DISCOVERY):
            raise PermissionDenied
        start_ip = request.POST.get('start_ip', '10.100.13.1')
        end_ip = request.POST.get('end_ip', '10.100.13.254')

        try:
            started = ScanManager.begin_scan(start_ip, end_ip)
        except ValueError as exc:
            messages.error(request, str(exc))
            return redirect('discovery:device_list')

        if started:
            messages.success(request, 'Network scan started.')
        else:
            messages.warning(request, 'A scan is already running.')

        return redirect('discovery:device_list')


class StopScanView(View):
    """Request the active scan to terminate."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest) -> HttpResponse:
        """Signal the active scanner to stop."""
        if not request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_DISCOVERY):
            raise PermissionDenied
        ScanManager.request_stop()
        messages.info(request, 'Stopping the scan...')
        return redirect('discovery:device_list')


class AddPortView(View):
    """Add a new port to the scan configuration."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest) -> HttpResponse:
        """Validate and persist an additional scan port."""
        if not request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_DISCOVERY):
            raise PermissionDenied
        port_str = request.POST.get('port_number')
        desc = request.POST.get('description')

        if desc and len(desc) > DiscoveryPort.MAX_DESCRIPTION_LENGTH:
            messages.error(request, 'Port descriptions must be at most 255 characters.')
        elif port_str and desc:
            try:
                port_int = int(port_str)
            except ValueError:
                messages.error(request, 'Invalid port number. Enter a value between 1 and 65535.')
            else:
                if not DiscoveryPort.MIN_PORT <= port_int <= DiscoveryPort.MAX_PORT:
                    messages.error(request, 'Invalid port number. Enter a value between 1 and 65535.')
                else:
                    _port, created = DiscoveryPort.objects.get_or_create(
                        port_number=port_int, defaults={'description': desc}
                    )
                    if created:
                        messages.success(request, f'Port {port_int} added to scan configuration.')
                    else:
                        messages.info(request, f'Port {port_int} is already in the scan configuration.')

        referer = request.META.get('HTTP_REFERER', '')
        if 'port-config' in referer:
            return redirect('discovery:port_config')
        return redirect('discovery:device_list')


class PortConfigView(UserPermissionRequiredMixin, DiscoveryContextMixin, View):
    """Display and manage port configuration."""

    http_method_names = ('get',)
    permission_required = AppPermissions.MANAGE_CERTIFICATE_DISCOVERY

    def get(self, request: HttpRequest) -> HttpResponse:
        """Render the port configuration page."""
        all_ports = DiscoveryPort.objects.all().order_by('port_number')
        context = self.get_context_data(scan_ports=all_ports)
        return render(request, 'discovery/port_config.html', context)


class DeletePortView(View):
    """Remove a port from the scan configuration."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest, port_id: int) -> HttpResponse:
        """Delete a configured scan port by primary key."""
        if not request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_DISCOVERY):
            raise PermissionDenied
        port = get_object_or_404(DiscoveryPort, id=port_id)
        port_num = port.port_number
        port.delete()
        messages.info(request, f'Port {port_num} removed from scan configuration.')

        referer = request.META.get('HTTP_REFERER', '')
        if 'port-config' in referer:
            return redirect('discovery:port_config')
        return redirect('discovery:device_list')


class ClearDevicesView(View):
    """Wipe the discovered devices inventory."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest) -> HttpResponse:
        """Delete all discovered devices from inventory."""
        if not request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_DISCOVERY):
            raise PermissionDenied
        with transaction.atomic():
            state, _created = DiscoveryScan.objects.select_for_update().get_or_create(pk=1)
            if state.is_running:
                messages.error(request, 'Stop the active scan before clearing the inventory.')
                return redirect('discovery:device_list')
            DiscoveredDevice.objects.all().delete()
        messages.success(request, 'Discovery inventory cleared.')
        return redirect('discovery:device_list')


class DeviceDetailView(UserPermissionRequiredMixin, DiscoveryContextMixin, View):
    """Show detail view for a discovered device."""

    http_method_names = ('get',)
    permission_required = AppPermissions.MANAGE_CERTIFICATE_DISCOVERY

    def get(self, request: HttpRequest, device_id: int) -> HttpResponse:
        """Render details for a single discovered device."""
        device = get_object_or_404(DiscoveredDevice, id=device_id)
        endpoints = (device.ssl_info or {}).get('endpoints', {})
        certificate_ids = [data['certificate_id'] for data in endpoints.values() if 'certificate_id' in data]
        certificates = CertificateModel.objects.in_bulk(certificate_ids)
        tls_endpoints = [
            (port, data, certificates.get(data.get('certificate_id')))
            for port, data in sorted(endpoints.items(), key=lambda item: int(item[0]))
        ]
        context = self.get_context_data(device=device, tls_endpoints=tls_endpoints)
        return render(request, 'discovery/device_detail.html', context)


class ExportCsvView(UserPermissionRequiredMixin, DiscoveryContextMixin, View):
    """Export the current discovery inventory to a CSV file."""

    http_method_names = ('get',)
    permission_required = AppPermissions.MANAGE_CERTIFICATE_DISCOVERY

    def get(self, request: HttpRequest) -> HttpResponseBase:  # noqa: ARG002
        """Return inventory rows as a downloadable CSV."""
        rows = (
            [d.ip_address, d.hostname, ', '.join(map(str, d.open_ports))] for d in DiscoveredDevice.objects.iterator()
        )
        return stream_csv_response(['IP', 'Hostname', 'Ports'], rows, 'inventory.csv')
