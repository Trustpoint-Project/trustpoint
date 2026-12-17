# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Test suite for the Backup views."""

from unittest.mock import patch, MagicMock, Mock
from django.test import TestCase, Client
from django.urls import reverse
from django.contrib.messages import get_messages
from django.contrib.auth import get_user_model
from django.core.management.base import CommandError
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage
from management.tests.ssh_helpers import SFTP_HOST_KEY
from management.models import BackupOptions
from management.backup_artifacts import verify_backup_manifest
from management.views.backup import get_backup_file_data, create_db_backup, run_backup
from util.sftp import SftpError
from pathlib import Path
import tempfile
import datetime
import io
import tarfile
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from django.contrib.auth.models import User
from django.contrib.auth.models import Permission
from django.contrib.messages import get_messages
from django.core.management.base import CommandError
from django.http import Http404
from django.test import Client, TestCase
from django.urls import reverse

from management.models import BackupOptions
from management.views.backup import BackupFileDownloadView, create_db_backup, get_backup_file_data
from util.sftp import SftpError

User = get_user_model()


def create_backup_test_user():
    """Create a user authorized to exercise backup management views."""
    user = User.objects.create_user(username='testuser', password='testpassword')
    permission = Permission.objects.get(codename='manage_backups')
    user.role.permissions.add(permission)
    return user


class GetBackupFileDataTest(TestCase):
    """Test suite for get_backup_file_data function."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)

    def test_get_backup_file_data_existing_file(self) -> None:
        """Test getting metadata for an existing backup file."""
        # Create a test file
        test_file = self.backup_dir / 'backup_test.dump.gz'
        test_file.write_text('test content')

        with patch('management.views.backup.settings') as mock_settings:
            mock_settings.BACKUP_FILE_PATH = self.backup_dir
            data = get_backup_file_data('backup_test.dump.gz')

        self.assertEqual(data['filename'], 'backup_test.dump.gz')
        self.assertIn('created_at', data)
        self.assertIn('modified_at', data)
        self.assertIn('size_kb', data)

    def test_get_backup_file_data_nonexistent_file(self) -> None:
        """Test getting metadata for a nonexistent file."""
        with patch('management.views.backup.settings') as mock_settings:
            mock_settings.BACKUP_FILE_PATH = self.backup_dir
            data = get_backup_file_data('nonexistent.dump.gz')

        self.assertEqual(data, {})

    def test_get_backup_file_data_directory(self) -> None:
        """Test getting metadata for a directory (should return empty dict)."""
        subdir = self.backup_dir / 'subdir'
        subdir.mkdir()

        with patch('management.views.backup.settings') as mock_settings:
            mock_settings.BACKUP_FILE_PATH = self.backup_dir
            data = get_backup_file_data('subdir')

        self.assertEqual(data, {})

    def test_get_backup_file_data_rejects_path_traversal(self) -> None:
        """Path-like filenames are not resolved outside the backup directory."""
        outside_file = self.backup_dir.parent / f'{self.backup_dir.name}-outside.dump.gz'
        outside_file.write_text('outside')
        self.addCleanup(lambda: outside_file.exists() and outside_file.unlink())

        with patch('management.views.backup.settings') as mock_settings:
            mock_settings.BACKUP_FILE_PATH = self.backup_dir
            data = get_backup_file_data(f'../{outside_file.name}')

        self.assertEqual(data, {})

    def test_get_backup_file_data_uses_manifest_created_at(self) -> None:
        """Creation time comes from the manifest when available."""
        from management.backup_artifacts import backup_manifest_path

        payload = self.backup_dir / 'backup_manifest.dump.gz'
        payload.write_bytes(b'payload')
        backup_manifest_path(payload).write_text(
            '{"manifest_version":1,"trustpoint_version":"1.0.0","database_engine":"postgresql",'
            '"crypto_backend_kind":"software","app_secret_backend_kind":"software",'
            '"payload_sha256":"' + 'a' * 64 + '","created_at":"2026-01-02T03:04:05Z"}'
        )

        with patch('management.views.backup.settings') as mock_settings:
            mock_settings.BACKUP_FILE_PATH = self.backup_dir
            data = get_backup_file_data(payload.name)

        self.assertEqual(data['created_at'], '2026-01-02 03:04:05')

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()


class CreateDbBackupTest(TestCase):
    """Test suite for create_db_backup function."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)

    @patch('management.views.backup.call_command')
    @patch('management.views.backup.dt')
    def test_create_db_backup_success(self, mock_datetime: MagicMock, mock_call_command: MagicMock) -> None:
        """Test successful database backup creation."""
        mock_now = Mock()
        mock_now.strftime.return_value = '2025-12-08_12-00-00'
        mock_datetime.datetime.now.return_value = mock_now
        mock_datetime.UTC = datetime.UTC

        filename = create_db_backup()

        self.assertRegex(filename, r'^backup_2025-12-08_12-00-00_[0-9a-f]{32}\.dump\.gz$')
        mock_call_command.assert_called_once_with('trustpointbackup', filename=filename)
        self.assertTrue(self.backup_dir.exists())

    @patch('management.management.commands.trustpointbackup.call_command')
    @patch('management.views.backup.dt')
    def test_backups_in_same_second_have_distinct_payloads_and_manifests(
        self,
        mock_datetime: MagicMock,
        mock_dbbackup: MagicMock,
    ) -> None:
        """Each returned filename identifies its own new payload and matching manifest."""
        mock_datetime.datetime.now.return_value.strftime.return_value = '2025-12-08_12-00-00'
        storage = FileSystemStorage(location=self.backup_dir)
        payloads = iter((b'first snapshot', b'second snapshot'))

        def save_dump(_command, _output_flag, filename, _compress_flag):
            storage.save(filename, ContentFile(next(payloads)))

        mock_dbbackup.side_effect = save_dump
        with self.settings(BACKUP_FILE_PATH=self.backup_dir):
            first = create_db_backup()
            second = create_db_backup()

        self.assertNotEqual(first, second)
        self.assertEqual((self.backup_dir / first).read_bytes(), b'first snapshot')
        self.assertEqual((self.backup_dir / second).read_bytes(), b'second snapshot')
        self.assertNotEqual(
            verify_backup_manifest(self.backup_dir / first).payload_sha256,
            verify_backup_manifest(self.backup_dir / second).payload_sha256,
        )

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()


class BackupManageViewTest(TestCase):
    """Test suite for the BackupManageView."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.client = Client()
        self.url = reverse('management:backups')
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)

        # Create and log in a test user
        self.user = create_backup_test_user()
        self.client.login(username='testuser', password='testpassword')

    @patch('management.views.backup.settings')
    def test_get_queryset_no_backup_dir(self, mock_settings: MagicMock) -> None:
        """Test get_queryset when backup directory doesn't exist."""
        mock_settings.BACKUP_FILE_PATH = Path('/nonexistent/path')

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['backup_files']), 0)

    @patch('management.views.backup.settings')
    def test_get_queryset_with_backup_files(self, mock_settings: MagicMock) -> None:
        """Test get_queryset with existing backup files."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create test backup files
        (self.backup_dir / 'backup_2025-12-08_10-00-00.dump.gz').write_text('test1')
        (self.backup_dir / 'backup_2025-12-08_11-00-00.dump.gz').write_text('test2')
        (self.backup_dir / 'other_file.txt').write_text('ignored')

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.context['backup_files']), 2)

    def test_get_context_data_no_saved_settings(self) -> None:
        """Test context data when no settings are saved."""
        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertIn('backup_options_form', response.context)
        self.assertFalse(response.context['has_saved_settings'])

    def test_get_context_data_with_saved_settings(self) -> None:
        """Test context data when settings are saved."""
        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            host='localhost',
            port=22,
            user='testuser',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
        )

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context['has_saved_settings'])

    def test_post_unknown_action(self) -> None:
        """Test POST with unknown action."""
        response = self.client.post(self.url, {'unknown_action': ''})

        self.assertEqual(response.status_code, 302)

    @patch('management.views.backup.queue_backup', return_value='a' * 32)
    def test_create_local_backup_success(self, enqueue: MagicMock) -> None:
        """Queue the job and show the pending backup on the management page."""
        from management.models.backup import BackupJob

        BackupJob.objects.create(pk='a' * 32)
        response = self.client.post(self.url, {'create_local_backup': ''}, follow=True)
        self.assertContains(response, 'Backup queued or in progress')
        enqueue.assert_called_once_with(upload=False)

    @patch('management.views.backup.queue_backup', side_effect=OSError('Disk full'))
    def test_create_local_backup_oserror(self, enqueue: MagicMock) -> None:
        """Report when the worker queue cannot accept a backup."""
        response = self.client.post(self.url, {'create_local_backup': ''}, follow=True)
        self.assertContains(response, 'Could not queue the backup.')
        enqueue.assert_called_once_with(upload=False)

    @patch('management.views.backup.queue_backup', return_value='a' * 32)
    def test_sftp_backup_is_queued(self, enqueue: MagicMock) -> None:
        """Queue off-site upload along with backup creation."""
        self.client.post(self.url, {'create_sftp_backup': ''})
        enqueue.assert_called_once_with(upload=True)

    @patch('management.views.backup.settings')
    @patch('management.views.backup.create_db_backup')
    @patch('management.views.backup.SftpClient')
    def test_create_sftp_backup_success(
        self, mock_sftp_client: MagicMock, mock_create_db_backup: MagicMock, mock_settings: MagicMock
    ) -> None:
        """Test creating a backup and uploading via SFTP."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        mock_settings.BACKUP_REMOTE_RETENTION_ENABLED = False
        mock_create_db_backup.return_value = 'backup_2025-10-30_12-00-00.dump.gz'
        mock_client = MagicMock()
        mock_client.remote_directory = '/remote/backups/'
        mock_sftp_client.return_value = mock_client

        # Create the backup file
        (self.backup_dir / 'backup_2025-10-30_12-00-00.dump.gz').write_text('test')

        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            host='localhost',
            port=22,
            user='user',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
            remote_directory='/remote/backups/',
        )

        filename = run_backup(upload=True)
        uploads = [args[1] for args, _ in mock_client.upload_file.call_args_list]
        self.assertEqual(uploads, [f'/remote/backups/{filename}.manifest.json', f'/remote/backups/{filename}'])
        mock_client.prune_backups.assert_not_called()

    @patch('management.views.backup.create_db_backup')
    def test_create_sftp_backup_db_error(self, mock_create_db_backup: MagicMock) -> None:
        """Test creating SFTP backup when database backup fails."""
        mock_create_db_backup.side_effect = OSError('Disk full')

        with self.assertRaisesRegex(OSError, 'Disk full'):
            run_backup(upload=True)

    @patch('management.views.backup.create_db_backup')
    def test_create_sftp_backup_no_settings(self, mock_create_db_backup: MagicMock) -> None:
        """Test creating SFTP backup without saved settings."""
        mock_create_db_backup.return_value = 'backup_2025-10-30_12-00-00.dump.gz'

        with self.assertRaises(BackupOptions.DoesNotExist):
            run_backup(upload=True)

    @patch('management.views.backup.settings')
    @patch('management.views.backup.create_db_backup')
    @patch('management.views.backup.SftpClient')
    def test_create_sftp_backup_client_creation_error(
        self, mock_sftp_client: MagicMock, mock_create_db_backup: MagicMock, mock_settings: MagicMock
    ) -> None:
        """Test SFTP backup when client creation fails."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        mock_create_db_backup.return_value = 'backup_2025-10-30_12-00-00.dump.gz'
        mock_sftp_client.side_effect = SftpError('Connection failed')

        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            host='localhost',
            port=22,
            user='user',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
        )

        with self.assertRaisesRegex(SftpError, 'Connection failed'):
            run_backup(upload=True)

    @patch('management.views.backup.settings')
    @patch('management.views.backup.create_db_backup')
    @patch('util.sftp.SftpClient._connect_sftp')
    def test_create_sftp_backup_upload_error(
        self, mock_connect_sftp: MagicMock, mock_create_db_backup: MagicMock, mock_settings: MagicMock
    ) -> None:
        """Real upload error conversion lets the view report failure and retain the local backup."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        mock_create_db_backup.return_value = 'backup_2025-10-30_12-00-00.dump.gz'
        ssh, sftp = MagicMock(), MagicMock()
        sftp.put.side_effect = PermissionError('Permission denied')
        mock_connect_sftp.return_value = (ssh, sftp)

        # Create the backup file
        local_file = self.backup_dir / 'backup_2025-10-30_12-00-00.dump.gz'
        local_file.write_text('test')

        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            host='localhost',
            port=22,
            user='user',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
        )

        local_file.with_name(f'{local_file.name}.manifest.json').write_text('manifest')
        with self.assertRaisesRegex(SftpError, 'Permission denied'):
            run_backup(upload=True)
        self.assertEqual(local_file.read_text(), 'test')
        ssh.close.assert_called_once()

    @patch('management.views.backup.settings')
    @patch('management.views.backup.create_db_backup')
    @patch('management.views.backup.SftpClient')
    def test_create_sftp_backup_remote_directory_variations(
        self, mock_sftp_client: MagicMock, mock_create_db_backup: MagicMock, mock_settings: MagicMock
    ) -> None:
        """Test SFTP backup with different remote directory formats."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        mock_create_db_backup.return_value = 'backup_test.dump.gz'

        # Create the backup file
        (self.backup_dir / 'backup_test.dump.gz').write_text('test')

        # Test with trailing slash
        mock_client = MagicMock()
        mock_client.remote_directory = '/path/'
        mock_sftp_client.return_value = mock_client

        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            host='localhost',
            port=22,
            user='user',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
            remote_directory='/path/',
        )

        run_backup(upload=True)

        call_args = mock_client.upload_file.call_args
        self.assertEqual(call_args[0][1], '/path/backup_test.dump.gz')

    @patch('management.views.backup.settings')
    @patch('management.views.backup.create_db_backup')
    @patch('management.views.backup.SftpClient')
    def test_create_sftp_backup_remote_directory_no_trailing_slash(
        self, mock_sftp_client: MagicMock, mock_create_db_backup: MagicMock, mock_settings: MagicMock
    ) -> None:
        """Test SFTP backup with remote directory without trailing slash."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        mock_create_db_backup.return_value = 'backup_test2.dump.gz'

        # Create the backup file
        (self.backup_dir / 'backup_test2.dump.gz').write_text('test')

        # Test without trailing slash
        mock_client = MagicMock()
        mock_client.remote_directory = '/path'
        mock_sftp_client.return_value = mock_client

        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            host='localhost',
            port=22,
            user='user',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
            remote_directory='/path',
        )

        run_backup(upload=True)

        call_args = mock_client.upload_file.call_args
        self.assertEqual(call_args[0][1], '/path/backup_test2.dump.gz')

    @patch('management.views.backup.SftpClient')
    def test_test_sftp_connection_success(self, mock_sftp_client: MagicMock) -> None:
        """Test testing SFTP connection successfully."""
        mock_client = MagicMock()
        mock_sftp_client.return_value = mock_client

        response = self.client.post(
            self.url,
            {
                'test_sftp_connection': '',
                'host': 'localhost',
                'host_key': SFTP_HOST_KEY,
                'port': 22,
                'user': 'user',
                'auth_method': BackupOptions.AuthMethod.PASSWORD,
                'password': 'password',
            },
        )

        self.assertEqual(response.status_code, 200)
        mock_client.test_connection.assert_called_once()
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('SFTP connection successful' in str(message) for message in messages))

    @patch('management.views.backup.SftpClient')
    def test_test_sftp_connection_failure(self, mock_sftp_client: MagicMock) -> None:
        """Test testing SFTP connection with failure."""
        mock_client = MagicMock()
        mock_client.test_connection.side_effect = SftpError('Connection refused')
        mock_sftp_client.return_value = mock_client

        response = self.client.post(
            self.url,
            {
                'test_sftp_connection': '',
                'host': 'localhost',
                'host_key': SFTP_HOST_KEY,
                'port': 22,
                'user': 'user',
                'auth_method': BackupOptions.AuthMethod.PASSWORD,
                'password': 'password',
            },
        )

        self.assertEqual(response.status_code, 200)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('SFTP connection failed' in str(message) for message in messages))

    def test_test_sftp_connection_invalid_form(self) -> None:
        """Test testing SFTP connection with invalid form data."""
        response = self.client.post(
            self.url,
            {
                'test_sftp_connection': '',
                'host': '',  # Missing required field
                'host_key': SFTP_HOST_KEY,
                'port': 22,
                'user': 'user',
            },
        )

        self.assertEqual(response.status_code, 200)

    def test_save_settings_success(self) -> None:
        """Test saving backup settings successfully."""
        response = self.client.post(
            self.url,
            {
                'save_backup_settings': '',
                'enable_sftp_storage': True,
                'host': 'localhost',
                'host_key': SFTP_HOST_KEY,
                'port': 22,
                'user': 'testuser',
                'auth_method': BackupOptions.AuthMethod.PASSWORD,
                'password': 'password',
                'remote_directory': '/remote/backups',
            },
        )

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Backup settings saved successfully' in str(message) for message in messages))

        # Verify settings were saved
        opts = BackupOptions.objects.get(pk=1)
        self.assertEqual(opts.host, 'localhost')
        self.assertEqual(opts.user, 'testuser')

    def test_save_settings_invalid_form(self) -> None:
        """Test saving backup settings with invalid form data."""
        response = self.client.post(
            self.url,
            {
                'save_backup_settings': '',
                'enable_sftp_storage': True,
                'host': '',  # Missing required field
                'host_key': SFTP_HOST_KEY,
                'port': 'invalid',  # Invalid port
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn('backup_options_form', response.context)

    def test_save_schedule_interval_creates_and_updates_schedule(self) -> None:
        """Saving an interval creates one repeating schedule and clearing it removes the schedule."""
        from django_q.models import Schedule

        data = {
            'save_backup_settings': '',
            'backup_schedule_enabled': True,
            'backup_interval_minutes': 30,
            'auth_method': BackupOptions.AuthMethod.PASSWORD,
            'remote_directory': '/remote/backups',
        }
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 302)
        schedule = Schedule.objects.get(name='scheduled_backup')
        self.assertEqual(schedule.func, 'management.tasks.run_scheduled_backup')
        self.assertEqual(schedule.schedule_type, Schedule.MINUTES)
        self.assertEqual(schedule.minutes, 30)
        self.assertEqual(schedule.repeats, -1)
        next_run = schedule.next_run

        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Schedule.objects.get(name='scheduled_backup').next_run, next_run)

        data['backup_schedule_enabled'] = False
        data['backup_interval_minutes'] = ''
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Schedule.objects.filter(name='scheduled_backup').exists())

    def test_save_interval_without_enabled_does_not_schedule(self) -> None:
        """An interval alone does not enable scheduled backups."""
        from django_q.models import Schedule

        response = self.client.post(
            self.url,
            {
                'save_backup_settings': '',
                'backup_interval_minutes': 30,
                'auth_method': BackupOptions.AuthMethod.PASSWORD,
                'remote_directory': '/remote/backups',
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Schedule.objects.filter(name='scheduled_backup').exists())

    @patch('management.views.backup.sync_backup_schedule', return_value=False)
    def test_save_settings_reports_schedule_failure(self, _sync: MagicMock) -> None:
        """Warn the user when the settings save but the schedule cannot be updated."""
        response = self.client.post(
            self.url,
            {
                'save_backup_settings': '',
                'backup_schedule_enabled': True,
                'backup_interval_minutes': 30,
                'auth_method': BackupOptions.AuthMethod.PASSWORD,
                'remote_directory': '/remote/backups',
            },
            follow=True,
        )
        self.assertContains(response, 'backup schedule could not be updated')

    @patch('management.views.backup.queue_backup')
    def test_scheduled_backup_uses_sftp_setting(self, enqueue: MagicMock) -> None:
        """The scheduled task reads current options and queues the configured storage mode."""
        from management.tasks import run_scheduled_backup

        BackupOptions.objects.create(
            pk=1,
            enable_sftp_storage=True,
            backup_schedule_enabled=True,
            backup_interval_minutes=15,
            host='localhost',
            user='user',
        )
        run_scheduled_backup()
        enqueue.assert_called_once_with(upload=True)

    @patch('management.views.backup.queue_backup')
    def test_scheduled_backup_runs_locally_when_sftp_disabled(self, enqueue: MagicMock) -> None:
        """The scheduled task queues a local backup when SFTP storage is disabled."""
        from management.tasks import run_scheduled_backup

        BackupOptions.objects.create(
            pk=1, enable_sftp_storage=False, backup_schedule_enabled=True, backup_interval_minutes=15
        )
        run_scheduled_backup()
        enqueue.assert_called_once_with(upload=False)

    @patch('management.views.backup.queue_backup')
    def test_scheduled_backup_skips_while_job_is_pending(self, enqueue: MagicMock) -> None:
        """A pending backup prevents scheduled runs from piling up in the queue."""
        from management.models.backup import BackupJob
        from management.tasks import run_scheduled_backup

        BackupOptions.objects.create(
            pk=1, enable_sftp_storage=False, backup_schedule_enabled=True, backup_interval_minutes=15
        )
        BackupJob.objects.create(pk='a' * 32)
        run_scheduled_backup()
        enqueue.assert_not_called()

    def test_stale_pending_backup_job_reports_failed(self) -> None:
        """A pending job without a running worker is reported as failed after the timeout window."""
        import datetime as dt

        from django.utils import timezone

        from management.models.backup import BackupJob
        from management.views.backup import BACKUP_JOB_STALE_AFTER, _backup_job

        job = BackupJob.objects.create(pk='b' * 32)
        BackupJob.objects.filter(pk=job.pk).update(
            created_at=timezone.now() - BACKUP_JOB_STALE_AFTER - dt.timedelta(seconds=1)
        )
        assert _backup_job(job.pk) == {'job_id': job.pk, 'status': 'failed'}
        job.refresh_from_db()
        assert job.succeeded is False

    def test_reset_settings(self) -> None:
        """Test resetting backup settings."""
        from django.utils import timezone
        from django_q.models import Schedule

        Schedule.objects.create(
            name='scheduled_backup',
            func='management.tasks.run_scheduled_backup',
            schedule_type=Schedule.MINUTES,
            minutes=30,
            next_run=timezone.now(),
        )
        # Create settings first
        BackupOptions.objects.create(
            host_key=SFTP_HOST_KEY,
            pk=1,
            enable_sftp_storage=True,
            backup_schedule_enabled=True,
            backup_interval_minutes=30,
            host='localhost',
            port=22,
            user='testuser',
            auth_method=BackupOptions.AuthMethod.PASSWORD,
            password='password',
        )

        response = self.client.post(self.url, {'reset_backup_settings': ''})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Backup settings have been reset' in str(message) for message in messages))

        # Verify settings and schedule were deleted
        self.assertFalse(BackupOptions.objects.filter(pk=1).exists())
        self.assertFalse(Schedule.objects.filter(name='scheduled_backup').exists())

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()


class BackupFileDownloadViewTest(TestCase):
    """Test suite for BackupFileDownloadView."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.client = Client()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)

        # Create and log in a test user
        self.user = create_backup_test_user()
        self.client.login(username='testuser', password='testpassword')

    @patch('management.views.backup.settings')
    def test_download_existing_file(self, mock_settings: MagicMock) -> None:
        """Test downloading an existing backup file."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create test backup file
        test_file = self.backup_dir / 'backup_test.dump.gz'
        test_file.write_bytes(b'test content')

        url = reverse('management:backup-download', kwargs={'filename': 'backup_test.dump.gz'})
        response = self.client.get(url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/octet-stream')
        self.assertIn('attachment', response['Content-Disposition'])
        self.assertTrue(response.streaming)
        self.assertEqual(b''.join(response.streaming_content), b'test content')
        self.assertTrue(response.closed)

    @patch('management.views.backup.settings')
    def test_download_existing_file_with_manifest_returns_bundle(self, mock_settings: MagicMock) -> None:
        """Test downloading a backup with its manifest sidecar as a ZIP bundle."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        test_file = self.backup_dir / 'backup_test.dump.gz'
        manifest_file = self.backup_dir / 'backup_test.dump.gz.manifest.json'
        test_file.write_bytes(b'test content')
        manifest_file.write_bytes(b'{"manifest_version":1}')

        url = reverse('management:backup-download', kwargs={'filename': 'backup_test.dump.gz'})
        response = self.client.get(url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/zip')
        self.assertIn('backup_test.zip', response['Content-Disposition'])

        self.assertTrue(response.streaming)
        with zipfile.ZipFile(io.BytesIO(b''.join(response.streaming_content))) as archive:
            self.assertEqual(
                set(archive.namelist()),
                {'backup_test.dump.gz', 'backup_test.dump.gz.manifest.json'},
            )
            self.assertEqual(archive.read('backup_test.dump.gz'), b'test content')
            self.assertEqual(archive.read('backup_test.dump.gz.manifest.json'), b'{"manifest_version":1}')
        self.assertTrue(response.closed)

    @patch('management.views.backup.settings')
    def test_download_nonexistent_file(self, mock_settings: MagicMock) -> None:
        """Test downloading a nonexistent backup file."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        url = reverse('management:backup-download', kwargs={'filename': 'nonexistent.dump.gz'})
        response = self.client.get(url)

        # Django test client returns 404 status code instead of raising Http404
        self.assertEqual(response.status_code, 404)

    @patch('management.views.backup.settings')
    def test_download_rejects_path_traversal(self, mock_settings: MagicMock) -> None:
        """Path-like filenames are rejected before resolving the requested file."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        outside_file = self.backup_dir.parent / f'{self.backup_dir.name}-outside.dump.gz'
        outside_file.write_bytes(b'outside')
        self.addCleanup(lambda: outside_file.exists() and outside_file.unlink())

        with self.assertRaises(Http404):
            BackupFileDownloadView().get(None, f'../{outside_file.name}')

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()


class BackupFilesDownloadMultipleViewTest(TestCase):
    """Test suite for BackupFilesDownloadMultipleView."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.client = Client()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)

        # Create and log in a test user
        self.user = create_backup_test_user()
        self.client.login(username='testuser', password='testpassword')

    @patch('management.views.backup.settings')
    def test_download_multiple_as_zip(self, mock_settings: MagicMock) -> None:
        """Test downloading multiple backups as ZIP containing one ZIP artifact per backup."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create test backup files
        (self.backup_dir / 'backup_1.dump.gz').write_bytes(b'content1')
        (self.backup_dir / 'backup_1.dump.gz.manifest.json').write_bytes(b'manifest1')
        (self.backup_dir / 'backup_2.dump.gz').write_bytes(b'content2')
        (self.backup_dir / 'backup_2.dump.gz.manifest.json').write_bytes(b'manifest2')

        url = reverse('management:backup-download-multiple', kwargs={'archive_format': 'zip'})
        response = self.client.post(url, {'selected': ['backup_1.dump.gz', 'backup_2.dump.gz']})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/octet-stream')
        self.assertIn('backups.zip', response['Content-Disposition'])
        self.assertTrue(response.streaming)
        with zipfile.ZipFile(io.BytesIO(b''.join(response.streaming_content))) as outer_archive:
            self.assertEqual(set(outer_archive.namelist()), {'backup_1.zip', 'backup_2.zip'})
            with zipfile.ZipFile(io.BytesIO(outer_archive.read('backup_1.zip'))) as artifact:
                self.assertEqual(set(artifact.namelist()), {'backup_1.dump.gz', 'backup_1.dump.gz.manifest.json'})
                self.assertEqual(artifact.read('backup_1.dump.gz'), b'content1')
                self.assertEqual(artifact.read('backup_1.dump.gz.manifest.json'), b'manifest1')

    @patch('management.views.backup.settings')
    def test_download_multiple_as_tar_gz(self, mock_settings: MagicMock) -> None:
        """Test downloading multiple backups as tar.gz containing one tar.gz artifact per backup."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create test backup files
        (self.backup_dir / 'backup_1.dump.gz').write_bytes(b'content1')
        (self.backup_dir / 'backup_1.dump.gz.manifest.json').write_bytes(b'manifest1')
        (self.backup_dir / 'backup_2.dump.gz').write_bytes(b'content2')
        (self.backup_dir / 'backup_2.dump.gz.manifest.json').write_bytes(b'manifest2')

        url = reverse('management:backup-download-multiple', kwargs={'archive_format': 'tar.gz'})
        response = self.client.post(url, {'selected': ['backup_1.dump.gz', 'backup_2.dump.gz']})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/octet-stream')
        self.assertIn('backups.tar.gz', response['Content-Disposition'])
        self.assertTrue(response.streaming)
        with tarfile.open(fileobj=io.BytesIO(b''.join(response.streaming_content)), mode='r:gz') as outer_archive:
            self.assertEqual(
                {member.name for member in outer_archive.getmembers()}, {'backup_1.tar.gz', 'backup_2.tar.gz'}
            )
            artifact_bytes = outer_archive.extractfile('backup_1.tar.gz')
            self.assertIsNotNone(artifact_bytes)
            with tarfile.open(fileobj=io.BytesIO(artifact_bytes.read()), mode='r:gz') as artifact:
                self.assertEqual(
                    {member.name for member in artifact.getmembers()},
                    {'backup_1.dump.gz', 'backup_1.dump.gz.manifest.json'},
                )
                payload_file = artifact.extractfile('backup_1.dump.gz')
                manifest_file = artifact.extractfile('backup_1.dump.gz.manifest.json')
                self.assertIsNotNone(payload_file)
                self.assertIsNotNone(manifest_file)
                self.assertEqual(payload_file.read(), b'content1')
                self.assertEqual(manifest_file.read(), b'manifest1')

    def test_download_multiple_no_selection(self) -> None:
        """Test downloading with no files selected."""
        url = reverse('management:backup-download-multiple', kwargs={'archive_format': 'zip'})
        response = self.client.post(url, {'selected': []})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('No files selected' in str(message) for message in messages))

    @patch('management.views.backup.settings')
    def test_download_multiple_no_valid_files(self, mock_settings: MagicMock) -> None:
        """Test downloading with no valid files."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        url = reverse('management:backup-download-multiple', kwargs={'archive_format': 'zip'})
        response = self.client.post(url, {'selected': ['nonexistent.dump.gz']})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('No valid files' in str(message) for message in messages))

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()


class BackupFilesDeleteMultipleViewTest(TestCase):
    """Test suite for BackupFilesDeleteMultipleView."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.client = Client()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)

        # Create and log in a test user
        self.user = create_backup_test_user()
        self.client.login(username='testuser', password='testpassword')

    @patch('management.views.backup.settings')
    def test_delete_multiple_success(self, mock_settings: MagicMock) -> None:
        """Test successfully deleting multiple backup files."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create test backup files
        file1 = self.backup_dir / 'backup_1.dump.gz'
        file2 = self.backup_dir / 'backup_2.dump.gz'
        file1.write_bytes(b'content1')
        file2.write_bytes(b'content2')

        url = reverse('management:backup-delete-multiple')
        response = self.client.post(url, {'selected': ['backup_1.dump.gz', 'backup_2.dump.gz']})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Deleted' in str(message) for message in messages))

        # Verify files were deleted
        self.assertFalse(file1.exists())
        self.assertFalse(file2.exists())

    def test_delete_multiple_no_selection(self) -> None:
        """Test deleting with no files selected."""
        url = reverse('management:backup-delete-multiple')
        response = self.client.post(url, {'selected': []})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('No files selected' in str(message) for message in messages))

    @patch('management.views.backup.settings')
    def test_delete_multiple_nonexistent_file(self, mock_settings: MagicMock) -> None:
        """Test deleting files that don't exist."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        url = reverse('management:backup-delete-multiple')
        response = self.client.post(url, {'selected': ['nonexistent.dump.gz']})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Errors deleting' in str(message) for message in messages))

    @patch('management.views.backup.settings')
    def test_delete_multiple_rejects_path_traversal(self, mock_settings: MagicMock) -> None:
        """Path-like selected filenames cannot delete files outside the backup directory."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir
        outside_file = self.backup_dir.parent / f'{self.backup_dir.name}-outside.dump.gz'
        outside_file.write_bytes(b'outside')
        self.addCleanup(lambda: outside_file.exists() and outside_file.unlink())

        url = reverse('management:backup-delete-multiple')
        response = self.client.post(url, {'selected': [f'../{outside_file.name}']})

        self.assertEqual(response.status_code, 302)
        self.assertTrue(outside_file.exists())
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Errors deleting' in str(message) for message in messages))

    @patch('management.views.backup.settings')
    def test_delete_multiple_mixed_results(self, mock_settings: MagicMock) -> None:
        """Test deleting with mix of existing and nonexistent files."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create one test backup file
        file1 = self.backup_dir / 'backup_1.dump.gz'
        file1.write_bytes(b'content1')

        url = reverse('management:backup-delete-multiple')
        response = self.client.post(url, {'selected': ['backup_1.dump.gz', 'nonexistent.dump.gz']})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        message_strs = [str(m) for m in messages]

        # Should have both success and error messages
        self.assertTrue(any('Deleted' in msg for msg in message_strs))
        self.assertTrue(any('Errors deleting' in msg for msg in message_strs))

    @patch('management.views.backup.settings')
    @patch('pathlib.Path.unlink')
    def test_delete_multiple_os_error(self, mock_unlink: MagicMock, mock_settings: MagicMock) -> None:
        """Test deleting files with OSError."""
        mock_settings.BACKUP_FILE_PATH = self.backup_dir

        # Create test backup file
        file1 = self.backup_dir / 'backup_1.dump.gz'
        file1.write_bytes(b'content1')

        # Mock unlink to raise OSError
        mock_unlink.side_effect = OSError('Permission denied')

        url = reverse('management:backup-delete-multiple')
        response = self.client.post(url, {'selected': ['backup_1.dump.gz']})

        self.assertEqual(response.status_code, 302)
        messages = list(get_messages(response.wsgi_request))
        self.assertTrue(any('Errors deleting' in str(message) for message in messages))

    def tearDown(self) -> None:
        """Clean up temporary directory."""
        self.temp_dir.cleanup()
