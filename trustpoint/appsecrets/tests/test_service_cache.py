# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Application-secret lookups must not query and reopen the key for every field."""

from __future__ import annotations

import os

import pytest

from appsecrets.service import clear_app_secret_cache, get_app_secret_service, load_software_kek

pytestmark = pytest.mark.django_db


def test_service_lookup_is_cached(django_assert_num_queries) -> None:
    """The second lookup reuses the resolved service without touching the database."""
    clear_app_secret_cache()
    first = get_app_secret_service()

    with django_assert_num_queries(0):
        second = get_app_secret_service()

    assert second is first


def test_kek_read_is_cached_and_follows_file_changes(tmp_path, monkeypatch) -> None:
    """A cached KEK is reused until the file metadata changes."""
    key = tmp_path / 'kek'
    key.write_text('ab' * 32, encoding='ascii')
    monkeypatch.setenv('TRUSTPOINT_SOFTWARE_KEK_FILE', str(key))
    assert load_software_kek() == bytes.fromhex('ab' * 32)

    key.write_text('cd' * 32, encoding='ascii')
    os.utime(key, ns=(key.stat().st_atime_ns, key.stat().st_mtime_ns + 10_000_000_000))

    assert load_software_kek() == bytes.fromhex('cd' * 32)
