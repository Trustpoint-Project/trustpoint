# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Resolve the client address asserted by a configured reverse proxy."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

from django.conf import settings

if TYPE_CHECKING:
    from django.http import HttpRequest

DEFAULT_TRUSTED_PROXIES: tuple[str, ...] = ('127.0.0.1', '::1')
MAX_ADDRESS_LENGTH = 64


def is_trusted_proxy(remote: str) -> bool:
    """Return whether a direct peer is a configured reverse proxy."""
    try:
        peer = ipaddress.ip_address(remote)
    except ValueError:
        return False
    for network in getattr(settings, 'TRUSTPOINT_TRUSTED_PROXY_IPS', DEFAULT_TRUSTED_PROXIES):
        try:
            if peer in ipaddress.ip_network(network, strict=False):
                return True
        except ValueError:
            continue
    return False


def client_address(request: HttpRequest) -> str:
    """Return the client address, trusting the proxy header only from a configured proxy.

    Rate-limit keys and audit records must not be built from a header an arbitrary
    client can set. The reverse proxy overwrites ``X-Real-IP`` for trusted peers.
    """
    remote = str(request.META.get('REMOTE_ADDR', ''))
    if is_trusted_proxy(remote):
        return str(request.META.get('HTTP_X_REAL_IP') or remote)[:MAX_ADDRESS_LENGTH]
    return remote[:MAX_ADDRESS_LENGTH]
