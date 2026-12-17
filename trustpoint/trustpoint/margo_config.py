# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Deployment configuration for Margo trust bundle publication."""

import re

from django.core.exceptions import ImproperlyConfigured

DEFAULT_MARGO_REFRESH_HINT = 3600
DEFAULT_MARGO_RATE_PER_MINUTE = 60


def _parse_positive_integer(raw: str, *, default: int, name: str, unit: str) -> int:
    value = raw.strip()
    if not value:
        return default
    try:
        parsed = int(value)
    except ValueError:
        parsed = 0
    if parsed <= 0:
        msg = f'{name} must be a positive integer number of {unit}.'
        raise ImproperlyConfigured(msg)
    return parsed


def parse_margo_refresh_hint(raw: str) -> int:
    """Validate the bundle refresh hint in seconds."""
    return _parse_positive_integer(
        raw,
        default=DEFAULT_MARGO_REFRESH_HINT,
        name='TRUSTPOINT_MARGO_REFRESH_HINT',
        unit='seconds',
    )


def parse_margo_rate_per_minute(raw: str) -> int:
    """Validate the per-client trust endpoint request budget."""
    return _parse_positive_integer(
        raw,
        default=DEFAULT_MARGO_RATE_PER_MINUTE,
        name='TRUSTPOINT_MARGO_RATE_PER_MINUTE',
        unit='requests per minute',
    )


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
