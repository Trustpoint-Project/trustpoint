# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Deployment configuration for Margo trust bundle publication."""

import re

from django.core.exceptions import ImproperlyConfigured

DEFAULT_MARGO_REFRESH_HINT = 3600


def parse_margo_refresh_hint(raw: str) -> int:
    """Validate the bundle refresh hint in seconds."""
    value = raw.strip()
    if not value:
        return DEFAULT_MARGO_REFRESH_HINT
    try:
        hint = int(value)
    except ValueError:
        hint = 0
    if hint <= 0:
        msg = 'TRUSTPOINT_MARGO_REFRESH_HINT must be a positive integer number of seconds.'
        raise ImproperlyConfigured(msg)
    return hint


def parse_margo_domains(raw: str, default: str) -> frozenset[str]:
    """Validate the comma-separated domain names and optional root alias."""
    names = [name.strip() for name in raw.split(',')] if raw.strip() else []
    domains: set[str] = set()
    for name in names:
        if not re.fullmatch(r'[a-z0-9_-][a-z0-9._-]{0,99}', name):
            msg = 'TRUSTPOINT_MARGO_DOMAINS must be a comma-separated list of valid lowercase domain names.'
            raise ImproperlyConfigured(msg)
        if name in domains:
            msg = f'Duplicate domain {name!r} in TRUSTPOINT_MARGO_DOMAINS.'
            raise ImproperlyConfigured(msg)
        domains.add(name)

    if default and default not in domains:
        msg = 'TRUSTPOINT_MARGO_DEFAULT_DOMAIN must name a domain in TRUSTPOINT_MARGO_DOMAINS.'
        raise ImproperlyConfigured(msg)
    return frozenset(domains)
