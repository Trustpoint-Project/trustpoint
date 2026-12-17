# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Bounded decompression for setup-wizard restore archives."""

import gzip
import zipfile
from pathlib import Path

import pytest
from django.core.exceptions import ValidationError

from setup_wizard import backup_restore


def test_materialized_restore_payload_is_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A gzip bomb is stopped by the decompressed-byte limit."""
    archive = tmp_path / 'backup.dump.gz'
    archive.write_bytes(gzip.compress(b'x' * 100))
    monkeypatch.setattr(backup_restore, 'restore_backup_staging_root', lambda: tmp_path)
    monkeypatch.setattr(backup_restore, 'MAX_RESTORE_DECOMPRESSED_BYTES', 10)

    with pytest.raises(ValidationError, match='exceeds'):
        backup_restore._materialize_restore_archive(archive)  # noqa: SLF001

    assert not list(tmp_path.glob('pgrestore-*.dump'))


def test_rejected_zip_cleans_all_extracted_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A manifest exceeding the cap must remove the already extracted payload."""
    archive = tmp_path / 'backup.zip'
    with zipfile.ZipFile(archive, 'w') as bundle:
        bundle.writestr('backup.dump', b'PGDMP')
        bundle.writestr('backup.dump.manifest.json', b'x' * 100)
    monkeypatch.setattr(backup_restore, 'restore_backup_staging_root', lambda: tmp_path)
    monkeypatch.setattr(backup_restore, 'MAX_RESTORE_DECOMPRESSED_BYTES', 10)

    with pytest.raises(ValidationError, match='exceeds'):
        backup_restore._extract_restore_bundle_if_needed(archive)  # noqa: SLF001

    assert list(tmp_path.iterdir()) == [archive]


def test_encrypted_zip_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Password-protected ZIP bundles produce a validation error instead of a crash."""
    archive = tmp_path / 'backup.zip'
    with zipfile.ZipFile(archive, 'w') as bundle:
        bundle.writestr('backup.dump', b'PGDMP')
        bundle.writestr('backup.dump.manifest.json', b'{}')
    monkeypatch.setattr(backup_restore, 'restore_backup_staging_root', lambda: tmp_path)

    def fail_open(*_args, **_kwargs):
        raise RuntimeError('File is encrypted, password required')

    monkeypatch.setattr(zipfile.ZipFile, 'open', fail_open)
    with pytest.raises(ValidationError, match='invalid'):
        backup_restore._extract_restore_bundle_if_needed(archive)  # noqa: SLF001
