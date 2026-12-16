# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Expose available trigger source filters for the editor catalog."""

from __future__ import annotations

from typing import Any

from devices.models import DeviceModel
from pki.models import CaModel, DomainModel

# shortcut: catalog is capped per source; add a search-backed picker when sites outgrow the editor.
MAX_TRIGGER_SOURCE_ITEMS = 500


def build_trigger_source_catalog() -> dict[str, Any]:
    """Return human-readable CA, domain, and device choices for trigger filters."""
    cas = [
        {
            'id': ca.id,
            'title': ca.unique_name,
            'active': bool(ca.is_active),
            'type': ca.get_ca_type_display() if ca.ca_type is not None else '',
        }
        for ca in CaModel.objects.only('id', 'unique_name', 'is_active', 'ca_type').order_by('unique_name')[
            :MAX_TRIGGER_SOURCE_ITEMS
        ]
    ]

    domains = [
        {
            'id': domain.id,
            'title': domain.unique_name,
            'active': bool(domain.is_active),
            'issuing_ca_id': domain.issuing_ca_id,
            'issuing_ca_title': domain.issuing_ca.unique_name if domain.issuing_ca is not None else '',
        }
        for domain in (
            DomainModel.objects.select_related('issuing_ca')
            .only('id', 'unique_name', 'is_active', 'issuing_ca_id', 'issuing_ca__unique_name')
            .order_by('unique_name')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    devices = [
        {
            'id': str(device.id),
            'title': device.common_name,
            'serial_number': device.serial_number or '',
            'domain_id': device.domain_id,
            'domain_title': device.domain.unique_name if device.domain is not None else '',
        }
        for device in (
            DeviceModel.objects.select_related('domain')
            .only('id', 'common_name', 'serial_number', 'domain_id', 'domain__unique_name')
            .order_by('common_name')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    return {
        'cas': cas,
        'domains': domains,
        'devices': devices,
    }
