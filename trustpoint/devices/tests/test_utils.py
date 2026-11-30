# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for device utility validation functions."""

import pytest
from django import forms

from devices.utils import (
    format_opc_server_url,
    parse_opc_server_url,
    validate_application_uri,
    validate_common_name_characters,
)


class TestOpcServerUrl:
    """Test OPC UA endpoint URL parsing and formatting."""

    @pytest.mark.parametrize(
        ('url', 'expected'),
        [
            ('opc.tcp://192.168.1.10:4840', ('192.168.1.10', 4840)),
            ('opc.tcp://gds.example/plant', ('gds.example', 4840)),
            ('opc.tcp://[::1]:4841', ('::1', 4841)),
            ('https://gds.example', ('gds.example', 443)),
        ],
    )
    def test_parse_opc_server_url(self, url, expected):
        assert parse_opc_server_url(url) == expected

    @pytest.mark.parametrize(
        'url',
        [
            'http://gds.example',
            'opc.tcp://',
            'opc.tcp://user:secret@gds.example:4840',
            'opc.tcp://gds.example:0',
            'opc.tcp://gds.example:70000',
        ],
    )
    def test_invalid_opc_server_url(self, url):
        with pytest.raises(forms.ValidationError):
            parse_opc_server_url(url)

    def test_format_opc_server_url_brackets_ipv6(self):
        assert format_opc_server_url('::1', 4840) == 'opc.tcp://[::1]:4840'
        assert format_opc_server_url('gds.example', 4840) == 'opc.tcp://gds.example:4840'


class TestValidateCommonNameCharacters:
    """Test common name character validation."""

    def test_valid_common_names(self):
        """Test that valid common names pass validation."""
        valid_names = [
            'example-device',
            'Example Device',
            'device123',
            'device-123',
            'Device 123',
            'device_with_underscores',
            'device_123',
            'Device_Name_123',
        ]
        for name in valid_names:
            validate_common_name_characters(name)

    def test_invalid_characters(self):
        """Test that common names with invalid characters fail."""
        invalid_names = [
            'device@example.com',
            'device.com/path',
            'device@evil.com',
            'device#fragment',
        ]
        for name in invalid_names:
            with pytest.raises(forms.ValidationError):
                validate_common_name_characters(name)

    def test_url_like_constructs(self):
        """Test that URL-like constructs are rejected."""
        url_like_names = [
            'http://example.com',
            'https://evil.com',
            'ftp://test.com',
            'device.com:8080',
        ]
        for name in url_like_names:
            with pytest.raises(forms.ValidationError):
                validate_common_name_characters(name)


class TestValidateApplicationUri:
    """Test application URI validation."""

    def test_valid_application_uris(self):
        """Test that valid application URIs pass validation."""
        valid_uris = [
            'urn:example:device:123',
            'custom://device/123',
            'opc.tcp://device.example.com:4840',
        ]
        for uri in valid_uris:
            validate_application_uri(uri)

    def test_invalid_application_uris(self):
        """Test that invalid application URIs fail."""
        invalid_uris = [
            'http://example.com',
            'https://example.com',
            'invalid-uri',
            '',  # Empty string
        ]
        for uri in invalid_uris:
            with pytest.raises(forms.ValidationError):
                validate_application_uri(uri)

    def test_http_https_rejected(self):
        """Test that HTTP and HTTPS schemes are rejected."""
        http_uris = [
            'http://example.com/app',
            'https://secure.example.com/api',
        ]
        for uri in http_uris:
            with pytest.raises(forms.ValidationError):
                validate_application_uri(uri)
