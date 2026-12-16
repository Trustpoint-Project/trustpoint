# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Regression tests for device selection shared by bulk delete and revoke views."""

from unittest.mock import patch

import pytest
from django.contrib.messages import get_messages
from django.contrib.messages.storage.fallback import FallbackStorage
from django.test import RequestFactory

from devices.models import DeviceModel
from devices.views.delete import AbstractBulkDeleteView
from devices.views.revoke import AbstractBulkRevokeView


def selection_view(view_type, pks):
    """Prepare a view with URL selections and a request message store."""
    request = RequestFactory().get('/')
    request.session = {}
    request._messages = FallbackStorage(request)
    view = view_type()
    view.setup(request, pks=pks)
    return view


@pytest.mark.parametrize('view_type', [AbstractBulkDeleteView, AbstractBulkRevokeView])
def test_bulk_selection_rejects_missing_ids_without_changing_devices(view_type, device_instance):
    """A partial match redirects and leaves every selected device intact."""
    device = device_instance['device']
    missing_pk = device.pk + 1000
    view = selection_view(view_type, f'{device.pk}/{missing_pk}')
    assert view._set_queryset(view.request) == 'devices:devices'
    assert view.missing == str(missing_pk)
    assert list(view.queryset) == [device]
    assert DeviceModel.objects.filter(pk=device.pk).exists()

    valid_view = selection_view(view_type, f'{device.pk}/')
    assert valid_view._set_queryset(valid_view.request) is None
    assert list(valid_view.queryset) == [device]


@pytest.mark.parametrize(
    'view_type,action',
    [
        (AbstractBulkDeleteView, 'delete'),
        (AbstractBulkRevokeView, 'revoke'),
    ],
)
@pytest.mark.parametrize('pks', ['', 'invalid', '1/1'])
def test_bulk_selection_keeps_action_specific_validation_messages(view_type, action, pks):
    """Empty, invalid, and duplicate selections retain the delete/revoke wording."""
    view = selection_view(view_type, pks)
    assert view._set_queryset(view.request) == 'devices:devices'
    assert [str(message) for message in get_messages(view.request)] == [
        f'Please select the devices you would like to {action}.'
    ]


def test_bulk_selection_get_annotates_credential_count(device_instance):
    """Confirmation rows avoid one count query per selected device."""
    device = device_instance['device']
    view = selection_view(AbstractBulkDeleteView, str(device.pk))
    assert view._set_queryset(view.request) is None
    selected = view.get_queryset().get(pk=device.pk)
    assert selected.domain_id == device.domain_id
    assert selected.issued_credential_count == device.issued_credentials.count()


def test_bulk_delete_blocks_devices_with_remote_credentials(device_instance):
    """Devices with remote RA credentials are rejected before deletion starts."""
    device = device_instance['device']
    request = RequestFactory().post('/', {'pks': str(device.pk)})
    request.session = {}
    request._messages = FallbackStorage(request)
    view = AbstractBulkDeleteView()
    view.setup(request)
    with patch.object(view, 'remote_credential_device_names', return_value=[device.common_name]):
        response = view.post(request)
    assert response.status_code == 302
    assert DeviceModel.objects.filter(pk=device.pk).exists()
    assert [str(message) for message in get_messages(request)] == [
        f'Cannot delete devices with remote RA credentials: {device.common_name}.'
    ]
