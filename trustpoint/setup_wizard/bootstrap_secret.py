# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Encrypt bootstrap-only secrets under the deployment's Django signing key."""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

_PREFIX = 'enc:v1:'


def _fernet() -> Fernet:
    digest = hashlib.sha256(settings.SECRET_KEY.encode('utf-8')).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_bootstrap_secret(value: str) -> str:
    """Encrypt a non-empty secret, leaving already encrypted values unchanged."""
    if not value or value.startswith(_PREFIX):
        return value
    token = _fernet().encrypt(value.encode('utf-8')).decode('ascii')
    return f'{_PREFIX}{token}'


def decrypt_bootstrap_secret(value: str) -> str:
    """Decrypt a stored bootstrap secret; plaintext legacy values pass through."""
    if not value.startswith(_PREFIX):
        return value
    try:
        return _fernet().decrypt(value[len(_PREFIX) :].encode('ascii')).decode('utf-8')
    except InvalidToken as exc:
        msg = 'Stored bootstrap secret could not be decrypted with the current Django signing key.'
        raise ValueError(msg) from exc
