# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Stage and restore PostgreSQL backup archives for the setup wizard."""

from __future__ import annotations

import contextlib
import gzip
import logging
import os
import shutil
import subprocess
import tempfile
import time
import uuid
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any

import psycopg
from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError
from packaging.version import InvalidVersion, Version

from management.backup_artifacts import (
    BackupManifestError,
    backup_manifest_path,
    load_backup_manifest,
    verify_backup_manifest,
)
from setup_wizard.models import SetupWizardConfigModel
from setup_wizard.operational_attach import (
    CompatibilitySeverity,
    OperationalDatabaseConfig,
    OperationalTargetInspector,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

MAX_RESTORE_OUTPUT_LENGTH = 4000
MAX_RESTORE_DECOMPRESSED_BYTES = 8 * 1024 * 1024 * 1024
RESTORE_COPY_CHUNK_BYTES = 1024 * 1024
MAX_RESTORE_MANIFEST_BYTES = 1024 * 1024
RESTORE_ADVISORY_LOCK = 0x5450524553544F52
GPG_EXECUTABLE = '/usr/bin/gpg'
RESTORE_COMMAND_TIMEOUT_SECONDS = 3600
RESTORE_STAGING_GRACE_SECONDS = 24 * 3600
RESTORE_INTERMEDIATE_PREFIXES = ('decrypted-', 'extracted-', 'pgrestore-')

logger = logging.getLogger(__name__)


def _require_restore_disk_space(directory: Path, required_bytes: int) -> None:
    """Refuse a restore stage when the staging filesystem lacks expected free space."""
    if required_bytes <= 0:
        return
    free_bytes = shutil.disk_usage(directory).free
    if free_bytes < required_bytes:
        msg = (
            f'Not enough free disk space for backup restore: need {required_bytes} bytes, '
            f'but only {free_bytes} bytes are available.'
        )
        raise DjangoValidationError(msg)


def cleanup_stale_restore_staging_files(staging_root: Path | None = None) -> None:
    """Remove abandoned restore intermediates left behind by a crashed process."""
    root = restore_backup_staging_root() if staging_root is None else staging_root
    if not root.is_dir():
        return
    cutoff = time.time() - RESTORE_STAGING_GRACE_SECONDS
    for path in root.iterdir():
        if not path.name.startswith(RESTORE_INTERMEDIATE_PREFIXES):
            continue
        try:
            if not (path.is_file() or path.is_symlink()) or path.lstat().st_mtime >= cutoff:
                continue
            path.unlink(missing_ok=True)
        except OSError:
            continue


def _write_restore_bytes(chunks: Iterable[bytes], destination: Any, *, limit: int | None = None) -> None:
    """Copy restore payload chunks and refuse to exceed the decompressed-byte limit."""
    max_bytes = MAX_RESTORE_DECOMPRESSED_BYTES if limit is None else limit
    written = 0
    for chunk in chunks:
        written += len(chunk)
        if written > max_bytes:
            msg = f'Backup restore payload exceeds the {max_bytes} byte limit.'
            raise DjangoValidationError(msg)
        destination.write(chunk)


def restore_backup_staging_root() -> Path:
    """Return the bootstrap-private directory for staged restore archives."""
    bootstrap_db_path = Path(str(settings.DATABASES['default']['NAME']))
    return bootstrap_db_path.parent / 'restore'


def staged_restore_archive(config_model: SetupWizardConfigModel) -> Path | None:
    """Return the staged restore archive path when it still exists."""
    configured_path = (config_model.restore_backup_archive_path or '').strip()
    if not configured_path:
        return None

    try:
        archive_path = Path(configured_path).resolve(strict=False)
    except (OSError, TypeError, ValueError):
        return None

    staging_root = restore_backup_staging_root().resolve(strict=False)
    if not archive_path.is_relative_to(staging_root) or not archive_path.is_file():
        return None
    return archive_path


def cleanup_staged_restore_archive(config_model: SetupWizardConfigModel) -> None:
    """Remove an obsolete staged restore archive."""
    archive_path = staged_restore_archive(config_model)
    if archive_path is None:
        return
    with contextlib.suppress(OSError):
        archive_path.unlink()


def stage_restore_backup_archive(uploaded_archive: Any) -> str:
    """Persist an uploaded restore archive in bootstrap-private storage."""
    original_name = str(getattr(uploaded_archive, 'name', '')).lower()
    suffixes = ('.dump.gz.gpg', '.dump.gpg', '.zip.gpg', '.dump.gz', '.dump', '.zip', '.gpg')
    suffix = next((value for value in suffixes if original_name.endswith(value)), '.dump')
    staging_root = restore_backup_staging_root()
    staging_root.mkdir(parents=True, exist_ok=True)
    staging_root.chmod(0o700)
    cleanup_stale_restore_staging_files(staging_root)
    upload_size = int(getattr(uploaded_archive, 'size', 0) or 0)
    _require_restore_disk_space(staging_root, upload_size * 2)
    archive_path = staging_root / f'restore-{uuid.uuid4().hex}{suffix}'
    try:
        with archive_path.open('xb') as destination:
            _write_restore_bytes(uploaded_archive.chunks(), destination)
        archive_path.chmod(0o600)
    except (OSError, DjangoValidationError):
        archive_path.unlink(missing_ok=True)
        raise
    return str(archive_path)


def _looks_like_gzip(path: Path) -> bool:
    """Return whether the file starts with the gzip magic bytes."""
    with path.open('rb') as file:
        return file.read(2) == b'\x1f\x8b'


def _looks_like_gpg(path: Path) -> bool:
    """Return whether the file looks like an OpenPGP encrypted payload."""
    with path.open('rb') as file:
        prefix = file.read(64)
    return prefix.startswith(b'-----BEGIN PGP MESSAGE-----') or prefix[:1] in {b'\x85', b'\x8c', b'\x8d'}


def _open_restore_archive(archive_path: Path) -> Any:
    """Open a staged restore archive, transparently decompressing gzip files."""
    if _looks_like_gzip(archive_path):
        return gzip.open(archive_path, 'rb')
    return archive_path.open('rb')


def _restore_archive_is_custom_pg_dump(archive_path: Path) -> bool:
    """Return whether the staged archive is a PostgreSQL custom-format dump."""
    with _open_restore_archive(archive_path) as archive_file:
        return bool(archive_file.read(5) == b'PGDMP')


def _materialize_restore_archive(archive_path: Path) -> Path:
    """Return an uncompressed file that restore subprocesses can read by file descriptor."""
    if not _looks_like_gzip(archive_path):
        return archive_path

    staging_root = restore_backup_staging_root()
    _require_restore_disk_space(
        staging_root,
        min(MAX_RESTORE_DECOMPRESSED_BYTES, max(archive_path.stat().st_size * 4, 1)),
    )
    materialized_path = staging_root / f'pgrestore-{uuid.uuid4().hex}.dump'
    try:
        with gzip.open(archive_path, 'rb') as source, materialized_path.open('wb') as destination:
            _write_restore_bytes(iter(lambda: source.read(RESTORE_COPY_CHUNK_BYTES), b''), destination)
        materialized_path.chmod(0o600)
    except DjangoValidationError:
        with contextlib.suppress(OSError):
            materialized_path.unlink()
        raise
    except (OSError, EOFError, zlib.error) as exc:
        with contextlib.suppress(OSError):
            materialized_path.unlink()
        msg = f'Backup restore payload could not be decompressed: {exc}'
        raise DjangoValidationError(msg) from exc
    return materialized_path


def _format_restore_process_output(completed_process: subprocess.CompletedProcess[bytes]) -> str:
    """Return bounded restore command output for the wizard."""
    stderr = completed_process.stderr.decode('utf-8', errors='replace').strip() if completed_process.stderr else ''
    stdout = completed_process.stdout.decode('utf-8', errors='replace').strip() if completed_process.stdout else ''
    output = stderr or stdout
    if len(output) > MAX_RESTORE_OUTPUT_LENGTH:
        return output[-MAX_RESTORE_OUTPUT_LENGTH:]
    return output


def _restore_failed_on_transaction_timeout(completed_process: subprocess.CompletedProcess[bytes]) -> bool:
    """Return whether pg_restore failed on a PostgreSQL transaction_timeout SET statement."""
    output = _format_restore_process_output(completed_process)
    return 'unrecognized configuration parameter "transaction_timeout"' in output


def _retry_custom_restore_without_transaction_timeout(
    *,
    materialized_restore_path: Path,
    common_args: list[str],
    env: dict[str, str],
) -> subprocess.CompletedProcess[bytes]:
    """Retry a custom dump restore after filtering unsupported transaction_timeout setup."""
    restore_options = ['--no-owner', '--no-privileges']
    dump_to_sql_command = [
        'pg_restore',
        '--format=custom',
        *restore_options,
        '--file=-',
        str(materialized_restore_path),
    ]
    with tempfile.TemporaryFile(dir=restore_backup_staging_root()) as sql:
        failure = _expand_restore_sql(dump_to_sql_command, env, sql)
        if failure is not None:
            return failure

        # pg_restore writes the session settings before any schema or COPY data.
        sql.seek(0)
        header = sql.read(RESTORE_COPY_CHUNK_BYTES)
        setting = b'SET transaction_timeout = 0;'
        offset = header.find(setting + b'\n')
        if offset < 0:
            return subprocess.CompletedProcess(dump_to_sql_command, 1, stderr=b'Missing transaction_timeout setting.')
        sql.seek(offset)
        sql.write(b' ' * len(setting))
        sql.seek(0)
        psql_command = ['psql', '--set', 'ON_ERROR_STOP=1', '--single-transaction', *common_args]
        return subprocess.run(  # noqa: S603
            psql_command,
            stdin=sql,
            env=env,
            capture_output=True,
            check=False,
            timeout=RESTORE_COMMAND_TIMEOUT_SECONDS,
        )


def _expand_restore_sql(
    command: list[str],
    env: dict[str, str],
    destination: Any,
) -> subprocess.CompletedProcess[bytes] | None:
    """Bound the SQL that pg_restore expands from the custom-format archive."""
    with (
        tempfile.TemporaryFile(dir=restore_backup_staging_root()) as diagnostics,
        subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=diagnostics) as process,  # noqa: S603
    ):
        output = process.stdout
        assert output is not None  # noqa: S101 - stdout is assigned by subprocess.PIPE
        try:
            _write_restore_bytes(iter(lambda: output.read(RESTORE_COPY_CHUNK_BYTES), b''), destination)
        except BaseException:
            process.kill()
            raise
        try:
            returncode = process.wait(timeout=RESTORE_COMMAND_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
        if returncode:
            diagnostics.seek(max(0, diagnostics.tell() - MAX_RESTORE_OUTPUT_LENGTH))
            return subprocess.CompletedProcess(command, returncode, stderr=diagnostics.read())
    return None


def _decrypt_restore_archive_if_needed(archive_path: Path, backup_password: str) -> Path | None:
    """Decrypt a GPG-encrypted restore archive and return the temporary decrypted file path."""
    if not backup_password:
        return None
    if not _looks_like_gpg(archive_path):
        return None

    archive_name = archive_path.name.lower()
    if archive_name.endswith('.zip.gpg'):
        decrypted_suffix = '.zip'
    elif archive_name.endswith('.gz.gpg'):
        decrypted_suffix = '.dump.gz'
    else:
        decrypted_suffix = '.dump'
    staging_root = restore_backup_staging_root()
    _require_restore_disk_space(
        staging_root,
        min(MAX_RESTORE_DECOMPRESSED_BYTES, max(archive_path.stat().st_size * 4, 1)),
    )
    decrypted_path = staging_root / f'decrypted-{uuid.uuid4().hex}{decrypted_suffix}'
    try:
        completed_process = subprocess.run(  # noqa: S603
            [
                GPG_EXECUTABLE,
                '--batch',
                '--yes',
                '--pinentry-mode',
                'loopback',
                '--passphrase-fd',
                '0',
                '--max-output',
                str(MAX_RESTORE_DECOMPRESSED_BYTES),
                '--output',
                str(decrypted_path),
                '--decrypt',
                str(archive_path),
            ],
            input=backup_password.encode('utf-8'),
            capture_output=True,
            check=False,
            timeout=RESTORE_COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        with contextlib.suppress(OSError):
            decrypted_path.unlink()
        msg = 'Backup archive decryption timed out.'
        raise DjangoValidationError(msg) from exc
    if completed_process.returncode != 0:
        output = _format_restore_process_output(completed_process)
        with contextlib.suppress(OSError):
            decrypted_path.unlink()
        msg = f'Backup archive decryption failed: {output or "gpg failed without output"}'
        raise DjangoValidationError(msg)

    try:
        decrypted_size = decrypted_path.stat().st_size
    except OSError as exc:
        with contextlib.suppress(OSError):
            decrypted_path.unlink()
        msg = f'Backup archive could not be read after decryption: {exc}'
        raise DjangoValidationError(msg) from exc
    if decrypted_size > MAX_RESTORE_DECOMPRESSED_BYTES:
        with contextlib.suppress(OSError):
            decrypted_path.unlink()
        msg = f'Backup restore payload exceeds the {MAX_RESTORE_DECOMPRESSED_BYTES} byte limit.'
        raise DjangoValidationError(msg)
    try:
        decrypted_path.chmod(0o600)
    except OSError as exc:
        with contextlib.suppress(OSError):
            decrypted_path.unlink()
        msg = f'Backup archive could not be prepared after decryption: {exc}'
        raise DjangoValidationError(msg) from exc
    return decrypted_path


def _restore_payload_suffix(filename: str) -> str:
    """Return a safe suffix for an extracted PostgreSQL backup payload."""
    normalized_name = filename.lower()
    if normalized_name.endswith('.dump.gz'):
        return '.dump.gz'
    if normalized_name.endswith('.dump'):
        return '.dump'
    return '.dump'


def _backup_payload_infos(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Return PostgreSQL dump payload members from a Trustpoint backup bundle."""
    payload_infos: list[zipfile.ZipInfo] = []
    for member in archive.infolist():
        if member.is_dir():
            continue
        member_name = Path(member.filename).name.lower()
        if member_name.endswith('.manifest.json'):
            continue
        if member_name.endswith(('.dump', '.dump.gz')):
            payload_infos.append(member)
    return payload_infos


def _extract_restore_bundle_if_needed(archive_path: Path) -> Path | None:
    """Extract a Trustpoint ZIP backup bundle and verify its manifest sidecar."""
    if not zipfile.is_zipfile(archive_path):
        return None

    payload_path: Path | None = None
    manifest_path: Path | None = None
    extracted = False
    try:
        with zipfile.ZipFile(archive_path) as backup_bundle:
            payload_infos = _backup_payload_infos(backup_bundle)
            if len(payload_infos) != 1:
                msg = 'Backup bundle must contain exactly one .dump or .dump.gz payload.'
                raise DjangoValidationError(msg)

            payload_info = payload_infos[0]
            payload_name = Path(payload_info.filename).name
            manifest_name = f'{payload_name}.manifest.json'
            manifest_info = next(
                (
                    member
                    for member in backup_bundle.infolist()
                    if not member.is_dir() and Path(member.filename).name == manifest_name
                ),
                None,
            )
            if manifest_info is None:
                msg = f'Backup bundle is missing matching manifest sidecar {manifest_name!r}.'
                raise DjangoValidationError(msg)

            staging_root = restore_backup_staging_root()
            staging_root.mkdir(parents=True, exist_ok=True)
            staging_root.chmod(0o700)
            if payload_info.file_size > MAX_RESTORE_DECOMPRESSED_BYTES:
                msg = f'Backup restore payload exceeds the {MAX_RESTORE_DECOMPRESSED_BYTES} byte limit.'
                raise DjangoValidationError(msg)
            if manifest_info.file_size > MAX_RESTORE_MANIFEST_BYTES:
                msg = f'Backup restore manifest exceeds the {MAX_RESTORE_MANIFEST_BYTES} byte limit.'
                raise DjangoValidationError(msg)
            _require_restore_disk_space(staging_root, payload_info.file_size + manifest_info.file_size)
            payload_path = staging_root / f'extracted-{uuid.uuid4().hex}{_restore_payload_suffix(payload_name)}'
            manifest_path = backup_manifest_path(payload_path)

            with backup_bundle.open(payload_info) as source, payload_path.open('wb') as destination:
                _write_restore_bytes(iter(lambda: source.read(RESTORE_COPY_CHUNK_BYTES), b''), destination)
            with backup_bundle.open(manifest_info) as source, manifest_path.open('wb') as destination:
                _write_restore_bytes(
                    iter(lambda: source.read(RESTORE_COPY_CHUNK_BYTES), b''),
                    destination,
                    limit=min(MAX_RESTORE_MANIFEST_BYTES, MAX_RESTORE_DECOMPRESSED_BYTES),
                )

            payload_path.chmod(0o600)
            manifest_path.chmod(0o600)
            verify_backup_manifest(payload_path)
            extracted = True
            return payload_path
    except (
        BackupManifestError,
        OSError,
        RuntimeError,
        EOFError,
        zlib.error,
        NotImplementedError,
        zipfile.BadZipFile,
    ) as exc:
        msg = f'Backup bundle is invalid: {exc}'
        raise DjangoValidationError(msg) from exc
    finally:
        if not extracted:
            for temporary_path in (manifest_path, payload_path):
                if temporary_path is not None:
                    with contextlib.suppress(OSError):
                        temporary_path.unlink()


def _operational_target(config_model: SetupWizardConfigModel) -> OperationalDatabaseConfig:
    """Build the operational target from the staged wizard configuration."""
    return OperationalDatabaseConfig(
        host=config_model.operational_db_host,
        port=config_model.operational_db_port,
        name=config_model.operational_db_name,
        user=config_model.operational_db_user,
        password=config_model.operational_db_password,
    )


def _ensure_restore_target_is_empty(config_model: SetupWizardConfigModel) -> None:
    """Refuse to overwrite a database that already contains schema objects."""
    target = _operational_target(config_model)
    try:
        has_objects = OperationalTargetInspector().database_has_objects(target)
    except psycopg.Error as exception:
        msg = f'Could not inspect the restore target database: {exception}'
        raise DjangoValidationError(msg) from exception
    if has_objects:
        msg = 'The target database is not empty. Choose an empty database for a restore.'
        raise DjangoValidationError(msg)


def _stamp_restored_app_version(*, database: OperationalDatabaseConfig, version: str) -> None:
    """Record the manifest version when a restored database has no version row."""
    try:
        parsed_version = Version(version)
    except InvalidVersion:
        return
    try:
        with (
            psycopg.connect(
                dbname=database.name,
                user=database.user,
                password=database.password,
                host=database.host,
                port=database.port,
                connect_timeout=5,
            ) as connection,
            connection.cursor() as cursor,
        ):
            cursor.execute("SELECT to_regclass('management_appversion')")
            row = cursor.fetchone()
            if row is None or row[0] is None:
                return
            cursor.execute('SELECT 1 FROM management_appversion LIMIT 1')
            if cursor.fetchone() is not None:
                return
            cursor.execute(
                """
                INSERT INTO management_appversion (id, version, container_id, last_updated)
                VALUES (1, %s, %s, NOW())
                """,
                [str(parsed_version), 'restored'],
            )
    except psycopg.Error as exception:
        logger.warning('Restored database application version could not be recorded: %s', exception)


def _staged_backend_kinds(config_model: SetupWizardConfigModel) -> tuple[str, str]:
    """Return the staged crypto and application-secret backend kinds."""
    if config_model.crypto_storage == SetupWizardConfigModel.CryptoStorageType.HsmStorage:
        crypto_kind = 'pkcs11'
    elif config_model.crypto_storage == SetupWizardConfigModel.CryptoStorageType.RestBackend:
        crypto_kind = 'rest'
    else:
        crypto_kind = 'software'
    app_secret_kind = (
        'pkcs11'
        if crypto_kind == 'pkcs11' and config_model.fresh_install_pkcs11_enforce_app_secret_protection
        else 'software'
    )
    return crypto_kind, app_secret_kind


def _validate_restore_manifest(extracted_path: Path | None, config_model: SetupWizardConfigModel) -> str | None:
    """Validate manifest version, database engine, and backend compatibility before restoring."""
    if extracted_path is None:
        return None
    manifest = load_backup_manifest(extracted_path)
    compatibility = manifest.version_check(current_version=str(settings.APP_VERSION))
    if compatibility.severity is CompatibilitySeverity.ERROR:
        raise DjangoValidationError(compatibility.message)
    crypto_kind, app_secret_kind = _staged_backend_kinds(config_model)
    if manifest.crypto_backend_kind not in {'', 'unconfigured'} and manifest.crypto_backend_kind != crypto_kind:
        msg = (
            f'The backup requires crypto backend {manifest.crypto_backend_kind!r}, '
            f'but this bootstrap is configured for {crypto_kind!r}.'
        )
        raise DjangoValidationError(msg)
    if manifest.app_secret_backend_kind not in {'', 'unconfigured'} and (
        manifest.app_secret_backend_kind != app_secret_kind
    ):
        msg = (
            f'The backup requires app-secret backend {manifest.app_secret_backend_kind!r}, '
            f'but this bootstrap is configured for {app_secret_kind!r}.'
        )
        raise DjangoValidationError(msg)
    return manifest.trustpoint_version


def _record_restored_app_version(
    config_model: SetupWizardConfigModel,
    version: str | None,
) -> None:
    """Stamp the manifest version after a successful restore when the database lacks one."""
    if version is None:
        return
    _stamp_restored_app_version(
        database=_operational_target(config_model),
        version=version,
    )


@contextlib.contextmanager
def _lock_restore_target(config_model: SetupWizardConfigModel) -> Iterator[None]:
    """Serialize Trustpoint restores on the target PostgreSQL database."""
    target = _operational_target(config_model)
    try:
        connection = psycopg.connect(
            dbname=target.name,
            user=target.user,
            password=target.password,
            host=target.host,
            port=target.port,
            connect_timeout=5,
            autocommit=True,
        )
    except psycopg.Error as exception:
        msg = f'Could not connect to the restore target database: {exception}'
        raise DjangoValidationError(msg) from exception
    with connection:
        try:
            row = connection.execute('SELECT pg_try_advisory_lock(%s)', (RESTORE_ADVISORY_LOCK,)).fetchone()
        except psycopg.Error as exception:
            msg = f'Could not reserve the restore target database: {exception}'
            raise DjangoValidationError(msg) from exception
        if not row or not row[0]:
            msg = 'Another backup restore is already running on the target database. Retry after it completes.'
            raise DjangoValidationError(msg)
        yield


def _restore_into_empty_target(
    config_model: SetupWizardConfigModel,
    materialized_restore_path: Path,
    common_args: list[str],
    env: dict[str, str],
) -> subprocess.CompletedProcess[bytes]:
    """Serialize empty-target checks and restores across bootstrap workers."""
    with _lock_restore_target(config_model):
        _ensure_restore_target_is_empty(config_model)
        command = [
            'pg_restore',
            '--format=custom',
            '--exit-on-error',
            '--single-transaction',
            '--no-owner',
            '--no-privileges',
            *common_args,
            str(materialized_restore_path),
        ]
        completed_process = subprocess.run(  # noqa: S603
            command,
            env=env,
            capture_output=True,
            check=False,
            timeout=RESTORE_COMMAND_TIMEOUT_SECONDS,
        )
        if completed_process.returncode != 0 and _restore_failed_on_transaction_timeout(completed_process):
            completed_process = _retry_custom_restore_without_transaction_timeout(
                materialized_restore_path=materialized_restore_path,
                common_args=common_args,
                env=env,
            )
    return completed_process


def _discard_restore_file(path: Path | None) -> None:
    """Remove a temporary restore file if it exists."""
    if path is not None:
        with contextlib.suppress(OSError):
            path.unlink(missing_ok=True)


def _discard_restore_extracted(path: Path | None) -> None:
    """Remove an extracted payload together with its generated manifest."""
    if path is not None:
        _discard_restore_file(backup_manifest_path(path))
        _discard_restore_file(path)


def _require_raw_dump_confirmation(extracted_path: Path | None, *, confirmed: bool) -> None:
    """Require explicit confirmation when a restore archive has no manifest sidecar."""
    if extracted_path is None and not confirmed:
        msg = (
            'This archive has no Trustpoint manifest sidecar. A raw PostgreSQL dump cannot be '
            'checked for Trustpoint release or backend compatibility. Confirm that you want '
            'to restore an unverified raw dump.'
        )
        raise DjangoValidationError(msg)


def _prepare_restore_payload(
    config_model: SetupWizardConfigModel,
    archive_path: Path,
    *,
    backup_password: str,
    confirm_unverified_raw_dump: bool,
) -> tuple[Path, str | None, list[Path]]:
    """Decrypt, verify, and materialize a restore payload, returning temp paths to clean later."""
    decrypted_path: Path | None = None
    extracted_path: Path | None = None
    try:
        decrypted_path = _decrypt_restore_archive_if_needed(archive_path, backup_password)
        extracted_path = _extract_restore_bundle_if_needed(decrypted_path or archive_path)
        _require_raw_dump_confirmation(extracted_path, confirmed=confirm_unverified_raw_dump)
        manifest_version = _validate_restore_manifest(extracted_path, config_model)
        source_path = extracted_path or decrypted_path or archive_path
        materialized_path = _materialize_restore_archive(source_path)
        temporary_paths: list[Path] = []
        if extracted_path is not None:
            if materialized_path == extracted_path:
                temporary_paths.append(extracted_path)
            else:
                _discard_restore_extracted(extracted_path)
        if decrypted_path is not None:
            if extracted_path is None and materialized_path == decrypted_path:
                temporary_paths.append(decrypted_path)
            else:
                _discard_restore_file(decrypted_path)
        if materialized_path != source_path:
            temporary_paths.append(materialized_path)
    except BaseException:
        _discard_restore_extracted(extracted_path)
        _discard_restore_file(decrypted_path)
        raise
    return materialized_path, manifest_version, temporary_paths


def _run_restore_command(
    config_model: SetupWizardConfigModel,
    materialized_restore_path: Path,
) -> subprocess.CompletedProcess[bytes]:
    """Run pg_restore against the operational database and convert tool errors."""
    env = {**os.environ, 'PGPASSWORD': config_model.operational_db_password}
    common_args = [
        '--host',
        config_model.operational_db_host,
        '--port',
        str(config_model.operational_db_port),
        '--username',
        config_model.operational_db_user,
        '--dbname',
        config_model.operational_db_name,
    ]
    try:
        if not _restore_archive_is_custom_pg_dump(materialized_restore_path):
            msg = (
                'Restore requires a PostgreSQL custom-format dump (.dump, .dump.gz) or a '
                'Trustpoint backup bundle. Plain SQL archives are not accepted.'
            )
            raise DjangoValidationError(msg)
        return _restore_into_empty_target(
            config_model,
            materialized_restore_path,
            common_args,
            env,
        )
    except FileNotFoundError as exception:
        error_message = f'Restore tool not available in this container: {exception.filename}.'
        raise DjangoValidationError(error_message) from exception
    except subprocess.TimeoutExpired as exception:
        command = exception.cmd[0] if isinstance(exception.cmd, (list, tuple)) and exception.cmd else 'restore command'
        msg = f'Restore command timed out after {RESTORE_COMMAND_TIMEOUT_SECONDS} seconds: {command}.'
        raise DjangoValidationError(msg) from exception
    except OSError as exception:
        msg = f'Restore tool failed: {exception}'
        raise DjangoValidationError(msg) from exception


def restore_operational_database_from_backup(
    config_model: SetupWizardConfigModel,
    *,
    backup_password: str = '',
    confirm_unverified_raw_dump: bool = False,
) -> None:
    """Restore the staged backup archive into the configured operational PostgreSQL database."""
    archive_path = staged_restore_archive(config_model)
    if archive_path is None:
        msg = 'No staged restore archive is available.'
        raise DjangoValidationError(msg)
    if _looks_like_gpg(archive_path) and not backup_password:
        msg_0 = 'This backup archive is encrypted. Enter the backup password.'
        raise DjangoValidationError(msg_0)

    cleanup_stale_restore_staging_files(archive_path.parent)
    materialized_restore_path, restore_manifest_version, temporary_paths = _prepare_restore_payload(
        config_model,
        archive_path,
        backup_password=backup_password,
        confirm_unverified_raw_dump=confirm_unverified_raw_dump,
    )
    try:
        completed_process = _run_restore_command(config_model, materialized_restore_path)
    finally:
        for temporary_path in temporary_paths:
            _discard_restore_extracted(temporary_path)

    if completed_process.returncode == 0:
        _record_restored_app_version(config_model, restore_manifest_version)
        return

    output = _format_restore_process_output(completed_process)
    msg = f'Database restore failed: {output or "restore command failed without output"}'
    raise DjangoValidationError(msg)
