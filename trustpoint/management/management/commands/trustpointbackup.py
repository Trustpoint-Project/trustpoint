# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management command to create a new local backup."""

import time
from contextlib import ExitStack, suppress
from pathlib import Path
from typing import Any

from django.conf import settings
from django.core.files import locks
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError, CommandParser

from management.backup_artifacts import backup_manifest_path, write_backup_manifest
from management.models import NotificationModel
from management.notifications import notify_operational_issue, resolve_operational_issue


class Command(BaseCommand):
    """A Django management command to create a new local DB backup (.dump.gz)."""

    help = 'Create a new local DB backup'

    def add_arguments(self, parser: CommandParser) -> None:
        """Adds command arguments/options."""
        parser.add_argument('--filename', type=str, required=True, help='Backup filename (e.g. dump.sql.gz)')
        parser.add_argument(
            '--keep-days',
            type=int,
            default=None,
            help=(
                'Delete local backups older than this many days after a successful run '
                f'(default: BACKUP_MAX_AGE_DAYS = {settings.BACKUP_MAX_AGE_DAYS}). Use 0 to keep every backup.'
            ),
        )

    def handle(self, *_args: tuple[str], **options: Any) -> None:
        """Executes the command."""
        filename: str = options.get('filename', '')
        if not filename:
            self.stdout.write('ERROR: No filename provided.')
            msg = 'No filename provided.'
            raise CommandError(msg)
        keep_days = options.get('keep_days')
        self.backup_trustpoint(filename, keep_days=settings.BACKUP_MAX_AGE_DAYS if keep_days is None else keep_days)

    def backup_trustpoint(self, filename: str, *, keep_days: int = 0) -> None:
        """Checks current state of trustpoint and acts accordingly."""
        if Path(filename).name != filename:
            msg = 'Backup filename must not include path separators.'
            raise CommandError(msg)
        backup_path = settings.BACKUP_FILE_PATH / filename
        pending_path = backup_path.with_name(f'.pending-{filename}')
        manifest_path = backup_manifest_path(backup_path)
        pending_metadata = pending_path.with_name(f'{pending_path.name}.metadata')
        metadata_path = backup_path.with_name(f'{filename}.metadata')
        # Hold the shared file lock until the matching alert update has finished.
        with ExitStack() as resources:
            payload_started = False
            try:
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                backup_path.parent.chmod(0o700)
                # Keep this file in place so every process locks the same inode.
                backup_lock = resources.enter_context((backup_path.parent / '.backup.lock').open('a'))
                if not locks.lock(backup_lock, locks.LOCK_EX):
                    msg = 'Unable to acquire the backup lock.'
                    raise CommandError(msg)  # noqa: TRY301
                if backup_path.exists():
                    msg = f'Backup file already exists: {filename}'
                    raise CommandError(msg)  # noqa: TRY301
                payload_started = True
                _cleanup_staging_files(backup_path.parent)
                call_command('dbbackup', '-o', pending_path.name, '-z')
                pending_path.chmod(0o600)
                write_backup_manifest(pending_path).replace(manifest_path)
                manifest_path.chmod(0o600)
                if pending_metadata.is_file():
                    pending_metadata.chmod(0o600)
                    pending_metadata.replace(metadata_path)
                pending_path.replace(backup_path)
            except Exception:
                # Do not leave a truncated dump that looks downloadable. Never
                # touch a pre-existing file that the guard above rejected.
                if payload_started:
                    with suppress(OSError):
                        pending_path.unlink(missing_ok=True)
                    with suppress(OSError):
                        backup_manifest_path(pending_path).unlink(missing_ok=True)
                    with suppress(OSError):
                        manifest_path.unlink(missing_ok=True)
                    with suppress(OSError):
                        pending_metadata.unlink(missing_ok=True)
                    with suppress(OSError):
                        metadata_path.unlink(missing_ok=True)
                notify_operational_issue(
                    'BACKUP_FAILED',
                    NotificationModel.NotificationMessageType.BACKUP_FAILED,
                    NotificationModel.NotificationTypes.CRITICAL,
                    {'stage': 'local backup creation'},
                )
                raise
            resolve_operational_issue('BACKUP_FAILED')
            removed = _prune_expired_backups(backup_path.parent, keep_days=keep_days, keep_path=backup_path)
        self.stdout.write(f'Backup manifest written: {manifest_path.name}')
        for name in removed:
            self.stdout.write(f'Removed expired backup: {name}')


STALE_DELETING_GRACE_SECONDS = 3600


def _cleanup_staging_files(backup_dir: Path) -> None:
    """Remove abandoned pending backups and stale interrupted delete files."""
    for abandoned in backup_dir.glob('.pending-*'):
        if abandoned.is_file() or abandoned.is_symlink():
            abandoned.unlink(missing_ok=True)
    _cleanup_stale_deleting_files(backup_dir)


def _cleanup_stale_deleting_files(backup_dir: Path) -> None:
    """Remove hidden backups left behind by an interrupted delete request."""
    cutoff = time.time() - STALE_DELETING_GRACE_SECONDS
    for staged in backup_dir.glob('.deleting-*'):
        try:
            if not (staged.is_file() or staged.is_symlink()) or staged.lstat().st_ctime >= cutoff:
                continue
            staged.unlink(missing_ok=True)
            suffix = staged.name.removeprefix('.deleting-')
            original_name = suffix.split('-', 1)[1] if '-' in suffix else ''
            if original_name:
                original_path = backup_dir / original_name
                backup_manifest_path(original_path).unlink(missing_ok=True)
                original_path.with_name(f'{original_name}.metadata').unlink(missing_ok=True)
        except OSError:
            continue


def _prune_expired_backups(backup_dir: Path, *, keep_days: int, keep_path: Path) -> list[str]:
    """Delete backups older than the retention window, always keeping the newest one."""
    if keep_days <= 0:
        return []
    cutoff = time.time() - keep_days * 86400
    backups: list[tuple[float, Path]] = []
    for path in backup_dir.glob('backup_*.dump.gz'):
        try:
            backups.append((path.stat().st_mtime, path))
        except OSError:
            continue
    if not backups:
        return []
    newest = max(backups, key=lambda item: (item[0], item[1].name))[1]
    removed: list[str] = []
    for modified_at, path in backups:
        if path in {keep_path, newest} or modified_at >= cutoff:
            continue
        try:
            path.unlink()
            backup_manifest_path(path).unlink(missing_ok=True)
            path.with_name(f'{path.name}.metadata').unlink(missing_ok=True)
        except OSError:
            continue
        removed.append(path.name)
    return removed
