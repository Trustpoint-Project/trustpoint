# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the backup file REST API."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

User = get_user_model()
BACKUP_NAME = 'backup_2026-01-01_00-00-00_test.dump.gz'


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def backup_client() -> APIClient:
    """Return a client allowed to manage backups."""
    role, _created = Group.objects.get_or_create(name='Backup Manager')
    role.permissions.add(Permission.objects.get(codename='manage_backups'))
    user = User.objects.create_user(username='backup-manager', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.fixture
def backup_dir(tmp_path: Path, settings) -> Path:
    """Point the backup directory at a temporary folder holding one backup file."""
    settings.BACKUP_FILE_PATH = tmp_path
    (tmp_path / BACKUP_NAME).write_bytes(b'x' * 32)
    return tmp_path


@pytest.mark.django_db
class TestBackupFileApi:
    """Backups can be created and downloaded by a scheduler instead of a human."""

    def test_list_and_retrieve(self, backup_client: APIClient, backup_dir: Path) -> None:
        """The list exposes file size and the retrieve returns one entry."""
        listing = backup_client.get(reverse('backup-file-list'))
        detail = backup_client.get(reverse('backup-file-detail', args=[BACKUP_NAME]))

        assert listing.status_code == status.HTTP_200_OK
        entry = next(item for item in listing.data['results'] if item['filename'] == BACKUP_NAME)
        assert entry['size_bytes'] == 32
        assert detail.status_code == status.HTTP_200_OK
        assert detail.data['filename'] == BACKUP_NAME

    def test_create_runs_the_backup_command(self, backup_client: APIClient, backup_dir: Path) -> None:
        """Creating a backup reports the new file instead of a redirect."""
        with patch('management.views.backup.create_db_backup', return_value=BACKUP_NAME) as create:
            response = backup_client.post(reverse('backup-file-list'))

        assert response.status_code == status.HTTP_201_CREATED
        create.assert_called_once_with()
        assert response.data['filename'] == BACKUP_NAME

    def test_create_reports_a_failed_command(self, backup_client: APIClient, backup_dir: Path) -> None:
        """A failing dump is a server error with a message, not a 202."""
        with patch('management.views.backup.create_db_backup', side_effect=OSError('disk full')):
            response = backup_client.post(reverse('backup-file-list'))

        assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
        assert response.data['detail'] == 'Backup failed. Check the server log for details.'
        assert 'disk full' not in response.data['detail']

    def test_download_streams_the_file(self, backup_client: APIClient, backup_dir: Path) -> None:
        """The download is an attachment; without a manifest the raw dump is streamed."""
        response = backup_client.get(reverse('backup-file-download', args=[BACKUP_NAME]))

        assert response.status_code == status.HTTP_200_OK
        assert response['Content-Type'] == 'application/octet-stream'

    def test_unknown_file_is_404(self, backup_client: APIClient, backup_dir: Path) -> None:
        """A filename outside the directory or a missing file is not served."""
        response = backup_client.get(reverse('backup-file-download', args=['backup_missing.dump.gz']))

        assert response.status_code == status.HTTP_404_NOT_FOUND

    def test_requires_manage_backups(self, api_client: APIClient, backup_dir: Path) -> None:
        """Backup files are not readable by any authenticated user."""
        role, _created = Group.objects.get_or_create(name='PlainViewer')
        user = User.objects.create_user(username='backup-viewer', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)

        response = api_client.get(reverse('backup-file-list'))

        assert response.status_code == status.HTTP_403_FORBIDDEN
