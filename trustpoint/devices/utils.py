# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Utility functions for the devices app."""

import ipaddress
from urllib.parse import urlparse

from django import forms

from util.validation import (
    MAX_PORT,
)
from util.validation import (
    ValidationError as GeneralValidationError,
)
from util.validation import (
    validate_application_uri as general_validate_application_uri,
)
from util.validation import (
    validate_common_name_characters as general_validate_common_name_characters,
)

OPC_SERVER_URL_DEFAULT_PORTS = {
    'opc.tcp': 4840,
    'opc.https': 443,
    'https': 443,
}


def parse_opc_server_url(opc_server_url: str) -> tuple[str, int]:
    """Validate an OPC UA endpoint URL and return its host and port."""
    value = opc_server_url.strip()
    parsed = urlparse(value)
    if parsed.scheme not in OPC_SERVER_URL_DEFAULT_PORTS:
        msg = 'Use an opc.tcp://, opc.https:// or https:// URL.'
        raise forms.ValidationError(msg)
    if not parsed.hostname:
        msg = 'The URL must include a host.'
        raise forms.ValidationError(msg)
    if parsed.username or parsed.password:
        msg = 'Do not include credentials in the URL; use the OPC User and OPC Password fields.'
        raise forms.ValidationError(msg)
    try:
        port = parsed.port
    except ValueError as exc:
        msg = 'The URL port must be between 1 and 65535.'
        raise forms.ValidationError(msg) from exc
    if port is None:
        port = OPC_SERVER_URL_DEFAULT_PORTS[parsed.scheme]
    if not 1 <= port <= MAX_PORT:
        msg = 'The URL port must be between 1 and 65535.'
        raise forms.ValidationError(msg)
    return parsed.hostname, port


def opc_server_url_ip_address(host: str) -> str | None:
    """Return an IP address string for an IP host, otherwise None."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def format_opc_server_url(host: str, port: int, scheme: str = 'opc.tcp') -> str:
    """Format a host and port as an OPC UA endpoint URL."""
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    return f'{scheme}://{host}:{port}'


def validate_common_name_characters(common_name: str) -> None:
    """Validate that the common name contains only safe characters and no URL-like constructs."""
    try:
        general_validate_common_name_characters(common_name)
    except GeneralValidationError as e:
        raise forms.ValidationError(str(e)) from e


def validate_application_uri(application_uri: str) -> None:
    """Validate that the application URI has a valid scheme and is not HTTP/HTTPS."""
    try:
        general_validate_application_uri(application_uri)
    except GeneralValidationError as e:
        raise forms.ValidationError(str(e)) from e
