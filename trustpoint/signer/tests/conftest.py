# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared fixtures for signer tests."""

from __future__ import annotations

import pytest

from management.models import SecurityConfig


@pytest.fixture(autouse=True)
def allow_signer_private_key_imports() -> None:
    """Permit imported signer keys in legacy signer tests."""
    SecurityConfig.objects.get_or_create(pk=1, defaults={'allow_imported_private_keys': True})
