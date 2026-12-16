# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""The REST device name rule must match the web form."""

from __future__ import annotations

import pytest

from devices.serializers import DeviceSerializer


@pytest.mark.parametrize('name', ['sensor-1', 'Sensor 1', 'plc_1'])
def test_valid_common_names_pass(name: str) -> None:
    serializer = DeviceSerializer(data={'common_name': name})
    serializer.is_valid()

    assert 'common_name' not in serializer.errors


@pytest.mark.parametrize('name', ['bad"name', 'bad/name', 'bad.name'])
def test_invalid_common_names_are_rejected(name: str) -> None:
    serializer = DeviceSerializer(data={'common_name': name})
    serializer.is_valid()

    assert 'common_name' in serializer.errors
