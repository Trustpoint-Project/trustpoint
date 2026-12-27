# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""SPIFFE ID validation and Margo identity path helpers."""

from __future__ import annotations

import re

SPIFFE_PATH_MAX_LENGTH = 512
SPIFFE_ID_MAX_LENGTH = len('spiffe://') + 255 + 1 + SPIFFE_PATH_MAX_LENGTH
SPIFFE_TRUST_DOMAIN_RE = re.compile(r'[a-z0-9._-]{1,255}')
SPIFFE_PATH_SEGMENT_RE = re.compile(r'[A-Za-z0-9._-]+')
_MARGO_WFM_PATH_LENGTH = 3
_MARGO_WFM_CLIENT_PATH_LENGTH = 5


def validate_trust_domain(trust_domain: str) -> str:
    """Return a valid SPIFFE trust domain or raise ``ValueError``."""
    if not SPIFFE_TRUST_DOMAIN_RE.fullmatch(trust_domain):
        msg = 'The SPIFFE trust domain must use lowercase letters, digits, dots, hyphens or underscores.'
        raise ValueError(msg)
    return trust_domain


def validate_path(path: str) -> str:
    """Validate a non-root SPIFFE path stored without a leading slash."""
    segments = path.split('/')
    if (
        not path
        or len(path) > SPIFFE_PATH_MAX_LENGTH
        or path.startswith('/')
        or path.endswith('/')
        or any(segment in {'', '.', '..'} or not SPIFFE_PATH_SEGMENT_RE.fullmatch(segment) for segment in segments)
    ):
        msg = 'The SPIFFE ID path must be a non-empty sequence of valid path segments.'
        raise ValueError(msg)
    return path


def validate_identity_namespace(path: str) -> None:
    """Reserve Margo paths for supported identities at assignment and issuance time."""
    if path.startswith('margo/') and not is_margo_identity_path(path):
        msg = 'The /margo/ namespace is reserved for documented Margo identity paths.'
        raise ValueError(msg)


def make_spiffe_id(trust_domain: str, path: str) -> str:
    """Build a validated SPIFFE ID from a trust domain and relative path."""
    return f'spiffe://{validate_trust_domain(trust_domain)}/{validate_path(path)}'


def parse_spiffe_id(uri: str) -> tuple[str, str]:
    """Return ``(trust_domain, path)`` for a valid SPIFFE ID URI."""
    if not uri.startswith('spiffe://'):
        msg = 'The SPIFFE ID must use the lowercase spiffe scheme.'
        raise ValueError(msg)
    trust_domain, _, path = uri.removeprefix('spiffe://').partition('/')
    return validate_trust_domain(trust_domain), validate_path(path)


def is_margo_identity_path(path: str) -> bool:
    """Return whether a SPIFFE path matches a documented Margo WFM identity pattern."""
    segments = path.split('/')
    if len(segments) == _MARGO_WFM_PATH_LENGTH and segments[:2] == ['margo', 'wfm']:
        wfm_id = segments[2]
        return bool(SPIFFE_PATH_SEGMENT_RE.fullmatch(wfm_id))
    if len(segments) == _MARGO_WFM_CLIENT_PATH_LENGTH and segments[:2] == ['margo', 'wfm'] and segments[3] == 'client':
        wfm_id, client_id = segments[2], segments[4]
        return bool(SPIFFE_PATH_SEGMENT_RE.fullmatch(wfm_id) and SPIFFE_PATH_SEGMENT_RE.fullmatch(client_id))
    return False
