# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Check whether a completed local backup exists within the configured interval."""

from __future__ import annotations

import math
import stat
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from management.backup_artifacts import MANIFEST_SUFFIX, BackupManifestError, load_backup_manifest
from management.models import NotificationModel
from management.notifications import notify_operational_issue, resolve_operational_issue
from setup_wizard.operational_attach import SUPPORTED_BACKUP_MANIFEST_VERSION

if TYPE_CHECKING:
    from collections.abc import Iterator


class Command(BaseCommand):
    """Warn when no recent completed local backup is available."""

    help = 'Check whether a completed local backup exists within the last configured number of days.'

    def add_arguments(self, parser: Any) -> None:
        """Add an optional maximum backup age in days."""
        parser.add_argument(
            '--max-age-days',
            type=float,
            default=settings.BACKUP_MAX_AGE_DAYS,
            help='Maximum backup age in days (default: BACKUP_MAX_AGE_DAYS, 7 days).',
        )

    def handle(self, *args: Any, **options: Any) -> None:  # noqa: ARG002
        """Find the latest completion timestamp and update the overdue warning."""
        max_age_days = options['max_age_days']
        if not math.isfinite(max_age_days) or max_age_days <= 0:
            msg = '--max-age-days must be a finite positive number.'
            raise CommandError(msg)

        now = timezone.now()
        backup_dir = Path(settings.BACKUP_FILE_PATH)
        recent_backup: datetime | None = None
        latest_backup: datetime | None = None
        try:
            for completed_at in self._completed_times(backup_dir, now):
                if latest_backup is None or completed_at > latest_backup:
                    latest_backup = completed_at
                if (now - completed_at).total_seconds() / 86400 <= max_age_days:
                    recent_backup = completed_at
                    break
        except FileNotFoundError:
            pass
        except OSError as exc:
            msg = f'Unable to inspect backups in {backup_dir}: {exc}'
            raise CommandError(msg) from exc

        if recent_backup is not None:
            resolve_operational_issue('BACKUP_OVERDUE')
            self.stdout.write(self.style.SUCCESS(f'Completed local backup found: {recent_backup.isoformat()}.'))
            return

        notify_operational_issue(
            'BACKUP_OVERDUE',
            NotificationModel.NotificationMessageType.BACKUP_OVERDUE,
            NotificationModel.NotificationTypes.WARNING,
            {
                'max_age_days': max_age_days,
                'last_backup': latest_backup.isoformat() if latest_backup else None,
            },
            strict=True,
            require_enabled=False,
        )
        self.stdout.write(self.style.WARNING(f'No completed local backup found within the last {max_age_days:g} days.'))

    @staticmethod
    def _candidates(backup_dir: Path) -> list[tuple[float, Path]]:
        """Return nonempty regular backup payloads ordered by newest file first."""
        candidates: list[tuple[float, Path]] = []
        for manifest_path in backup_dir.iterdir():
            if not manifest_path.name.endswith(MANIFEST_SUFFIX) or manifest_path.name == MANIFEST_SUFFIX:
                continue
            backup_path = manifest_path.with_name(manifest_path.name.removesuffix(MANIFEST_SUFFIX))
            try:
                payload_stat = backup_path.lstat()
                manifest_stat = manifest_path.lstat()
            except FileNotFoundError:
                continue
            if (
                not stat.S_ISREG(manifest_stat.st_mode)
                or not stat.S_ISREG(payload_stat.st_mode)
                or payload_stat.st_size == 0
            ):
                continue
            candidates.append((payload_stat.st_mtime, backup_path))
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates

    @classmethod
    def _completed_times(cls, backup_dir: Path, now: datetime) -> Iterator[datetime]:
        """Yield valid completion timestamps newest file first.

        Manifests are written after dbbackup succeeds. This checks availability
        and age; payload integrity verification remains a separate operation.
        """
        for _mtime, backup_path in cls._candidates(backup_dir):
            try:
                manifest = load_backup_manifest(backup_path)
            except (BackupManifestError, FileNotFoundError):
                continue
            if (
                manifest.manifest_version != SUPPORTED_BACKUP_MANIFEST_VERSION
                or not manifest.payload_sha256
                or not manifest.created_at
            ):
                continue
            try:
                completed_at = datetime.fromisoformat(manifest.created_at)
            except ValueError:
                continue
            if timezone.is_naive(completed_at) or completed_at > now:
                continue
            yield completed_at

    @classmethod
    def _latest_backup(cls, backup_dir: Path, now: datetime) -> datetime | None:
        """Return the latest completion timestamp across all valid local backups."""
        latest = None
        for completed_at in cls._completed_times(backup_dir, now):
            if latest is None or completed_at > latest:
                latest = completed_at
        return latest
