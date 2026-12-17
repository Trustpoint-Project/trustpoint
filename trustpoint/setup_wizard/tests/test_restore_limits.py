# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Bounded decompression for setup-wizard restore archives."""

import gzip
import os
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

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


def test_truncated_gzip_is_wrapped_and_cleans_materialized_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A truncated gzip upload becomes a validation error and leaves no temp dump."""
    archive = tmp_path / 'backup.dump.gz'
    archive.write_bytes(gzip.compress(b'PGDMP' + b'x' * 100)[:15])
    monkeypatch.setattr(backup_restore, 'restore_backup_staging_root', lambda: tmp_path)

    with pytest.raises(ValidationError, match='could not be decompressed'):
        backup_restore._materialize_restore_archive(archive)  # noqa: SLF001

    assert not list(tmp_path.glob('pgrestore-*.dump'))


def test_corrupt_zip_member_is_wrapped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A corrupt ZIP member does not escape as a server error."""
    archive = tmp_path / 'backup.zip'
    with zipfile.ZipFile(archive, 'w') as bundle:
        bundle.writestr('backup.dump', b'PGDMP')
        bundle.writestr('backup.dump.manifest.json', b'{}')
    monkeypatch.setattr(backup_restore, 'restore_backup_staging_root', lambda: tmp_path)

    def corrupt_open(*_args, **_kwargs):
        raise zlib.error('bad compressed data stream')

    monkeypatch.setattr(zipfile.ZipFile, 'open', corrupt_open)
    with pytest.raises(ValidationError, match='invalid'):
        backup_restore._extract_restore_bundle_if_needed(archive)  # noqa: SLF001


def test_restore_disk_space_is_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Restore refuses to materialize when the staging filesystem is nearly full."""
    archive = tmp_path / 'backup.dump.gz'
    archive.write_bytes(gzip.compress(b'PGDMP'))
    monkeypatch.setattr(backup_restore, 'restore_backup_staging_root', lambda: tmp_path)
    monkeypatch.setattr(
        backup_restore.shutil,
        'disk_usage',
        lambda _path: SimpleNamespace(free=1),
    )

    with pytest.raises(ValidationError, match='Not enough free disk space'):
        backup_restore._materialize_restore_archive(archive)  # noqa: SLF001

    assert not list(tmp_path.glob('pgrestore-*.dump'))


def test_stale_restore_intermediates_are_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Old restore temp files are swept, while fresh intermediates are kept."""
    old_file = tmp_path / 'pgrestore-old.dump'
    old_file.write_bytes(b'old')
    fresh_file = tmp_path / 'decrypted-fresh.dump'
    fresh_file.write_bytes(b'fresh')
    unrelated = tmp_path / 'restore-archive.dump'
    unrelated.write_bytes(b'keep')
    old_time = backup_restore.time.time() - backup_restore.RESTORE_STAGING_GRACE_SECONDS - 60
    os.utime(old_file, (old_time, old_time))

    backup_restore.cleanup_stale_restore_staging_files(tmp_path)

    assert not old_file.exists()
    assert fresh_file.exists()
    assert unrelated.exists()
