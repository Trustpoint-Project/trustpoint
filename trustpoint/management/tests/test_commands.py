# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Test suite for Django management commands."""

import importlib
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from io import StringIO
from pathlib import Path
from threading import Event
from unittest.mock import MagicMock, Mock, call, patch

from django.conf import settings
from django.core.files import locks
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase
from packaging.version import Version

from management.backup_artifacts import backup_manifest_path
from management.models import AppVersion


class CompileMsgCommandTest(TestCase):
    """Test suite for compilemsg command."""

    def test_compilemsg_inherits_from_compilemessages(self) -> None:
        """Test that compilemsg is an alias for compilemessages."""
        from management.management.commands.compilemsg import Command
        from django.core.management.commands.compilemessages import Command as CompileMessagesCommand

        # Verify it inherits from the right class
        self.assertTrue(issubclass(Command, CompileMessagesCommand))


class BootstrapManagerCommandTest(TestCase):
    """Test suite for bootstrap_manager command helpers."""

    @patch('setup_wizard.management.commands.bootstrap_manager.call_command')
    def test_compile_messages_ignores_virtualenv_locales(self, mock_call_command: MagicMock) -> None:
        """Test bootstrap message compilation ignores dependency locale files."""
        from setup_wizard.management.commands.bootstrap_manager import Command  # noqa: PLC0415

        output = Mock()

        Command._compile_messages(output)  # noqa: SLF001

        mock_call_command.assert_called_once()
        call_args = mock_call_command.call_args.args
        assert call_args[:5] == ('compilemessages', '-l', 'de', '-l', 'en')
        assert '--ignore' in call_args
        assert '.venv' in call_args
        output.write.assert_called_once_with('Compiling translation messages...')

    @patch('setup_wizard.startup_strategies.call_command')
    @patch('setup_wizard.management.commands.bootstrap_manager.call_command')
    def test_container_uses_precompiled_translations(
        self, mock_call_command: MagicMock, runtime_call: MagicMock
    ) -> None:
        """Both startup phases leave image-provided translation catalogs untouched."""
        from django.test import override_settings
        from setup_wizard.management.commands.bootstrap_manager import Command
        from setup_wizard.startup_strategies import RuntimeInitialization

        with override_settings(DOCKER_CONTAINER=True):
            Command._compile_messages(Mock())
            RuntimeInitialization._compile_messages(Mock())

        mock_call_command.assert_not_called()
        runtime_call.assert_not_called()


class MakeMsgCommandTest(TestCase):
    """Test suite for makemsg command."""

    def test_makemsg_has_custom_msgmerge_options(self) -> None:
        """Test that makemsg has custom msgmerge options."""
        from management.management.commands.makemsg import Command

        command = Command()
        expected_options = ['-q', '-N', '--backup=none', '--previous', '--update']

        self.assertEqual(command.msgmerge_options, expected_options)


class PrintVersionCommandTest(TestCase):
    """Test suite for printversion command."""

    def test_printversion_outputs_app_version(self) -> None:
        """Test that printversion outputs the application version."""
        out = StringIO()
        call_command('printversion', stdout=out)

        output = out.getvalue().strip()
        self.assertEqual(output, settings.APP_VERSION)

    def test_printversion_help_text(self) -> None:
        """Test that printversion has correct help text."""
        from management.management.commands.printversion import Command

        command = Command()
        self.assertIn('version', command.help.lower())


class InitTrustpointCommandTest(TestCase):
    """Test suite for inittrustpoint command."""

    @patch('management.management.commands.inittrustpoint.Path.open')
    @patch('management.management.commands.inittrustpoint.call_command')
    def test_inittrustpoint_with_migrations(self, mock_call_command: MagicMock, mock_open_file: MagicMock) -> None:
        """Test inittrustpoint runs migrations by default."""
        mock_open_file.return_value.__enter__.return_value.read.return_value = 'test-container-id'

        out = StringIO()
        call_command('inittrustpoint', stdout=out)

        # Should call migrate, collectstatic, compilemessages
        calls = [call[0][0] for call in mock_call_command.call_args_list]
        self.assertIn('migrate', calls)
        self.assertIn('collectstatic', calls)
        self.assertIn('compilemessages', calls)

    @patch('management.management.commands.inittrustpoint.Path.open')
    @patch('management.management.commands.inittrustpoint.call_command')
    def test_inittrustpoint_without_migrations(self, mock_call_command: MagicMock, mock_open_file: MagicMock) -> None:
        """Test inittrustpoint skips migrations with --nomigrations."""
        mock_open_file.return_value.__enter__.return_value.read.return_value = 'test-container-id'

        out = StringIO()
        call_command('inittrustpoint', '--nomigrations', stdout=out)

        # Should NOT call migrate
        calls = [call[0][0] for call in mock_call_command.call_args_list]
        self.assertNotIn('migrate', calls)
        # But should still call collectstatic and compilemessages
        self.assertIn('collectstatic', calls)
        self.assertIn('compilemessages', calls)

    @patch('management.management.commands.inittrustpoint.Path.open')
    @patch('management.management.commands.inittrustpoint.call_command')
    def test_inittrustpoint_with_tls(self, mock_call_command: MagicMock, mock_open_file: MagicMock) -> None:
        """Test inittrustpoint prepares TLS with --tls option."""
        mock_open_file.return_value.__enter__.return_value.read.return_value = 'test-container-id'

        out = StringIO()
        call_command('inittrustpoint', '--tls', stdout=out)

        # Should call tls_cred
        calls = [call[0][0] for call in mock_call_command.call_args_list]
        self.assertIn('tls_cred', calls)

    @patch('management.management.commands.inittrustpoint.Path.open')
    @patch('management.management.commands.inittrustpoint.call_command')
    def test_inittrustpoint_container_id_not_found(
        self, mock_call_command: MagicMock, mock_open_file: MagicMock
    ) -> None:
        """Test inittrustpoint handles missing /etc/hostname file."""
        mock_open_file.side_effect = FileNotFoundError()

        out = StringIO()
        call_command('inittrustpoint', stdout=out)

        # Should still complete successfully
        output = out.getvalue()
        self.assertIn('initializing', output.lower())

    @patch('management.management.commands.inittrustpoint.Path.open')
    @patch('management.management.commands.inittrustpoint.call_command')
    def test_inittrustpoint_creates_app_version(self, mock_call_command: MagicMock, mock_open_file: MagicMock) -> None:
        """Test inittrustpoint creates AppVersion record."""
        mock_open_file.return_value.__enter__.return_value.read.return_value = 'container-123'

        out = StringIO()
        call_command('inittrustpoint', stdout=out)

        # Should create AppVersion
        app_version = AppVersion.objects.get(pk=1)
        self.assertEqual(app_version.version, settings.APP_VERSION)
        self.assertEqual(app_version.container_id, 'container-123')


class StartupManagerCommandTest(TestCase):
    """Test suite for startup_manager command."""

    def test_startup_accepts_environment_without_dotenv_file(self) -> None:
        """Deployment-provided settings do not require a .env file in the image."""
        from setup_wizard.management.commands.startup_manager import Command

        command = Command()
        with patch('pathlib.Path.exists', return_value=False), patch.object(command, 'manage_startup') as startup:
            command.handle()

        startup.assert_called_once_with()

    @patch('setup_wizard.management.commands.startup_manager.call_command')
    @patch('setup_wizard.management.commands.startup_manager.CompletedRuntimeStartupStrategy')
    @patch('setup_wizard.management.commands.startup_manager.StartupContextBuilder')
    def test_startup_manager_operational_startup(
        self,
        mock_builder: MagicMock,
        mock_strategy_class: MagicMock,
        mock_call_command: MagicMock,
    ) -> None:
        """Test startup_manager executes the operational startup path."""
        with patch('setup_wizard.management.commands.startup_manager.AppVersion.objects.first') as mock_first:
            mock_first.return_value = None

            mock_context = Mock()
            mock_context.is_wizard_completed = True
            mock_builder_instance = Mock()
            mock_builder_instance.with_db_version.return_value = mock_builder_instance
            mock_builder_instance.collect_backend_state.return_value = mock_builder_instance
            mock_builder_instance.collect_appsecret_state.return_value = mock_builder_instance
            mock_builder_instance.collect_tls_staging_state.return_value = mock_builder_instance
            mock_builder_instance.build.return_value = mock_context
            mock_builder.return_value = mock_builder_instance

            mock_strategy = Mock()
            mock_strategy_class.return_value = mock_strategy

            out = StringIO()
            call_command('startup_manager', stdout=out)

            self.assertEqual(
                mock_call_command.call_args_list,
                [
                    call('migrate'),
                    call('create_default_cert_profiles'),
                    call('create_default_agent_profile_definitions'),
                    call('sync_security_config'),
                ],
            )
            mock_strategy_class.assert_called_once_with()
            mock_strategy.execute.assert_called_once_with(mock_context)

    @patch('setup_wizard.management.commands.startup_manager.call_command')
    @patch('setup_wizard.management.commands.startup_manager.CompletedRuntimeStartupStrategy')
    @patch('setup_wizard.management.commands.startup_manager.StartupContextBuilder')
    def test_startup_manager_runtime_error_becomes_command_error(
        self,
        mock_builder: MagicMock,
        mock_strategy_class: MagicMock,
        mock_call_command: MagicMock,
    ) -> None:
        """Test startup_manager reports operational dependency failures clearly."""
        with patch('setup_wizard.management.commands.startup_manager.AppVersion.objects.first') as mock_first:
            mock_first.return_value = None

            mock_context = Mock()
            mock_builder_instance = Mock()
            mock_builder_instance.with_db_version.return_value = mock_builder_instance
            mock_builder_instance.collect_backend_state.return_value = mock_builder_instance
            mock_builder_instance.collect_appsecret_state.return_value = mock_builder_instance
            mock_builder_instance.collect_tls_staging_state.return_value = mock_builder_instance
            mock_builder_instance.build.return_value = mock_context
            mock_builder.return_value = mock_builder_instance
            mock_strategy = Mock()
            mock_strategy.execute.side_effect = RuntimeError('missing backend')
            mock_strategy_class.return_value = mock_strategy

            out = StringIO()
            with self.assertRaises(CommandError):
                call_command('startup_manager', stdout=out)

            self.assertEqual(
                mock_call_command.call_args_list,
                [
                    call('migrate'),
                    call('create_default_cert_profiles'),
                    call('create_default_agent_profile_definitions'),
                    call('sync_security_config'),
                ],
            )
            mock_strategy_class.assert_called_once_with()

    def test_startup_manager_version_parsing(self) -> None:
        """Test startup_manager can parse version from settings."""
        from setup_wizard.management.commands.startup_manager import Command

        command = Command()
        version = command._parse_version('1.2.3')

        self.assertIsInstance(version, Version)
        self.assertEqual(str(version), '1.2.3')


class TlsCredCommandTest(TestCase):
    """Test suite for tls_cred command."""

    @patch('management.management.commands.tls_cred.TlsServerCredentialGenerator')
    @patch('management.management.commands.tls_cred.CredentialModel')
    @patch('management.management.commands.tls_cred.ActiveTrustpointTlsServerCredentialModel')
    @patch('management.management.commands.tls_cred.NGINX_KEY_PATH')
    @patch('management.management.commands.tls_cred.NGINX_CERT_PATH')
    @patch('management.management.commands.tls_cred.NGINX_CERT_CHAIN_PATH')
    def test_tls_cred_write_out(
        self,
        mock_chain_path: MagicMock,
        mock_cert_path: MagicMock,
        mock_key_path: MagicMock,
        mock_active: MagicMock,
        mock_credential: MagicMock,
        mock_generator_class: MagicMock,
    ) -> None:
        """Test tls_cred command with --write_out option."""
        # Setup mocks
        mock_generator = Mock()
        mock_generator_class.return_value = mock_generator
        mock_tls_cred = Mock()
        mock_generator.generate_tls_server_credential.return_value = mock_tls_cred

        # Setup mock for the saved credential (this is what gets assigned to active_tls.credential)
        mock_saved_cred = Mock()

        # Setup mock for private key chain
        mock_key_serializer = Mock()
        mock_key_pem = Mock()
        mock_key_pem.decode.return_value = 'private_key'
        mock_key_serializer.as_pkcs8_pem.return_value = mock_key_pem

        # Setup mock for certificate chain
        mock_cert_serializer = Mock()
        mock_cert_pem = Mock()
        mock_cert_pem.decode.return_value = 'certificate'
        mock_cert_serializer.as_pem.return_value = mock_cert_pem

        # Setup mock for chain
        mock_chain_serializer = Mock()
        mock_chain_pem = Mock()
        mock_chain_pem.decode.return_value = 'chain'
        mock_chain_serializer.as_pem.return_value = mock_chain_pem

        mock_saved_cred.get_private_key_serializer.return_value = mock_key_serializer
        mock_saved_cred.get_certificate_serializer.return_value = mock_cert_serializer
        mock_saved_cred.get_certificate_chain_serializer.return_value = mock_chain_serializer
        mock_saved_cred.get_certificate().fingerprint.return_value = b'\x00\x01\x02\x03' * 8  # 32 bytes

        mock_credential.save_credential_serializer.return_value = mock_saved_cred

        mock_active_instance = Mock()
        mock_active.objects.get_or_create.return_value = (mock_active_instance, True)

        out = StringIO()
        call_command('tls_cred', '--write_out', stdout=out)

        # Verify write_text was called
        mock_key_path.write_text.assert_called_once()
        mock_cert_path.write_text.assert_called_once()
        mock_chain_path.write_text.assert_called_once()

    @patch('management.management.commands.tls_cred.TlsServerCredentialGenerator')
    @patch('management.management.commands.tls_cred.CredentialModel')
    @patch('management.management.commands.tls_cred.ActiveTrustpointTlsServerCredentialModel')
    def test_tls_cred_without_write_out(
        self, mock_active: MagicMock, mock_credential: MagicMock, mock_generator_class: MagicMock
    ) -> None:
        """Test tls_cred command without --write_out option."""
        # Setup mocks
        mock_generator = Mock()
        mock_generator_class.return_value = mock_generator
        mock_tls_cred = Mock()
        mock_generator.generate_tls_server_credential.return_value = mock_tls_cred

        # Setup mock for the saved credential (this is what gets assigned to active_tls.credential)
        mock_saved_cred = Mock()

        # Setup mock for private key chain
        mock_key_serializer = Mock()
        mock_key_pem = Mock()
        mock_key_pem.decode.return_value = 'private_key'
        mock_key_serializer.as_pkcs8_pem.return_value = mock_key_pem

        # Setup mock for certificate chain
        mock_cert_serializer = Mock()
        mock_cert_pem = Mock()
        mock_cert_pem.decode.return_value = 'certificate'
        mock_cert_serializer.as_pem.return_value = mock_cert_pem

        # Setup mock for chain
        mock_chain_serializer = Mock()
        mock_chain_pem = Mock()
        mock_chain_pem.decode.return_value = 'chain'
        mock_chain_serializer.as_pem.return_value = mock_chain_pem

        mock_saved_cred.get_private_key_serializer.return_value = mock_key_serializer
        mock_saved_cred.get_certificate_serializer.return_value = mock_cert_serializer
        mock_saved_cred.get_certificate_chain_serializer.return_value = mock_chain_serializer
        mock_saved_cred.get_certificate().fingerprint.return_value = b'\x00\x01\x02\x03' * 8  # 32 bytes

        mock_credential.save_credential_serializer.return_value = mock_saved_cred

        mock_active_instance = Mock()
        mock_active.objects.get_or_create.return_value = (mock_active_instance, True)

        out = StringIO()
        call_command('tls_cred', stdout=out)

        output = out.getvalue()
        self.assertIn('TLS Server Credential generated successfully', output)


class TrustpointBackupCommandTest(TestCase):
    """Test suite for trustpointbackup command."""

    def setUp(self) -> None:
        """Keep backup files and the shared lock in an isolated directory."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.backup_dir = Path(directory.name)
        override = self.settings(BACKUP_FILE_PATH=self.backup_dir)
        override.enable()
        self.addCleanup(override.disable)

    @patch('management.management.commands.trustpointbackup.write_backup_manifest')
    @patch('management.management.commands.trustpointbackup.call_command')
    def test_same_filename_commands_cannot_overlap(
        self,
        mock_dbbackup: MagicMock,
        mock_write_manifest: MagicMock,
    ) -> None:
        """The second command waits for the first, then rejects its existing filename."""
        dumping = Event()
        second_started = Event()
        release_dump = Event()
        storage = FileSystemStorage(location=self.backup_dir)
        path = self.backup_dir / 'scheduled.dump.gz'
        manifest_path = backup_manifest_path(path)

        def dump(_command, _flag, filename, _compress):
            dumping.set()
            assert release_dump.wait(timeout=10)
            storage.save(filename, ContentFile(b'first snapshot'))

        def write_manifest(payload_path):
            staged_manifest = backup_manifest_path(payload_path)
            staged_manifest.write_bytes(payload_path.read_bytes())
            return staged_manifest

        def run(second=False):
            if second:
                second_started.set()
            try:
                call_command('trustpointbackup', '--filename=scheduled.dump.gz', stdout=StringIO())
            except CommandError as exc:
                return str(exc)
            return 'success'

        mock_dbbackup.side_effect = dump
        mock_write_manifest.side_effect = write_manifest
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(run)
            try:
                self.assertTrue(dumping.wait(timeout=5))
                second = pool.submit(run, True)
                self.assertTrue(second_started.wait(timeout=5))
                with (self.backup_dir / '.backup.lock').open('a') as competing_lock:
                    acquired = locks.lock(competing_lock, locks.LOCK_EX | locks.LOCK_NB)
                    self.assertFalse(acquired, 'A separate file descriptor must not acquire the active backup lock')
            finally:
                release_dump.set()
            self.assertEqual(first.result(timeout=10), 'success')
            self.assertIn('already exists', second.result(timeout=10))

        mock_dbbackup.assert_called_once()
        mock_write_manifest.assert_called_once_with(path.with_name(f'.pending-{path.name}'))
        self.assertEqual(path.read_bytes(), b'first snapshot')
        self.assertEqual(manifest_path.read_bytes(), b'first snapshot')
        self.assertEqual(list(self.backup_dir.glob('*.dump.gz')), [path])

    @patch('management.management.commands.trustpointbackup.write_backup_manifest')
    @patch('management.management.commands.trustpointbackup.call_command')
    def test_trustpointbackup_prunes_expired_backups_but_keeps_the_newest(
        self,
        mock_call_command: MagicMock,
        mock_write_manifest: MagicMock,
    ) -> None:
        """Retention removes old local dumps and their manifests, never the newest."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            expired = root / 'backup_expired.dump.gz'
            expired.write_bytes(b'expired')
            backup_manifest_path(expired).write_bytes(b'expired')
            newest = root / 'backup_newest.dump.gz'
            newest.write_bytes(b'newest')
            nine_days_ago = time.time() - 9 * 86400
            eight_days_ago = time.time() - 8 * 86400
            os.utime(expired, (nine_days_ago, nine_days_ago))
            os.utime(newest, (eight_days_ago, eight_days_ago))

            def dump(_command, _flag, filename, _compress):
                (root / filename).write_bytes(b'backup')

            def manifest(path):
                target = backup_manifest_path(path)
                target.write_bytes(b'manifest')
                return target

            mock_call_command.side_effect = dump
            mock_write_manifest.side_effect = manifest
            with self.settings(BACKUP_FILE_PATH=root):
                call_command(
                    'trustpointbackup',
                    '--filename=backup_current.dump.gz',
                    '--keep-days=7',
                    stdout=StringIO(),
                )

            assert not expired.exists()
            assert not backup_manifest_path(expired).exists()
            assert not newest.exists()
            assert (root / 'backup_current.dump.gz').exists()

        mock_call_command.assert_called_once()
        mock_write_manifest.assert_called_once()

    @patch('management.management.commands.trustpointbackup.write_backup_manifest')
    @patch('management.management.commands.trustpointbackup.call_command')
    def test_trustpointbackup_rejects_existing_filename(
        self,
        mock_call_command: MagicMock,
        mock_write_manifest: MagicMock,
    ) -> None:
        """An explicit existing filename must not return or modify an older backup."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'existing.dump.gz'
            path.write_bytes(b'old snapshot')
            manifest_path = backup_manifest_path(path)
            manifest_path.write_bytes(b'old manifest')

            with self.settings(BACKUP_FILE_PATH=Path(directory)):
                with self.assertRaisesMessage(CommandError, 'already exists'):
                    call_command('trustpointbackup', '--filename=existing.dump.gz')

            self.assertEqual(path.read_bytes(), b'old snapshot')
            self.assertEqual(manifest_path.read_bytes(), b'old manifest')
            self.assertEqual(list(Path(directory).glob('*.dump.gz')), [path])

        mock_call_command.assert_not_called()
        mock_write_manifest.assert_not_called()

    @patch('management.management.commands.trustpointbackup.locks.lock', return_value=False)
    @patch('management.management.commands.trustpointbackup.call_command')
    def test_trustpointbackup_requires_lock(
        self,
        mock_call_command: MagicMock,
        _mock_lock: MagicMock,
    ) -> None:
        """Never create a backup when the filesystem cannot provide a lock."""
        with self.assertRaisesMessage(CommandError, 'Unable to acquire the backup lock'):
            call_command('trustpointbackup', '--filename=unlocked.dump.gz')
        mock_call_command.assert_not_called()

    @patch('management.management.commands.trustpointbackup.write_backup_manifest')
    @patch('management.management.commands.trustpointbackup.call_command')
    def test_trustpointbackup_with_filename(
        self,
        mock_call_command: MagicMock,
        mock_write_manifest: MagicMock,
    ) -> None:
        """Test trustpointbackup command with filename option."""
        out = StringIO()

        def dump(_command, _flag, filename, _compress):
            (self.backup_dir / filename).write_bytes(b'backup')

        def manifest(path):
            target = backup_manifest_path(path)
            target.write_bytes(b'manifest')
            return target

        mock_call_command.side_effect = dump
        mock_write_manifest.side_effect = manifest
        call_command('trustpointbackup', '--filename=test_backup.dump.gz', stdout=out)
        self.assertTrue((self.backup_dir / 'test_backup.dump.gz').is_file())

        # Should call dbbackup with the filename
        mock_call_command.assert_called_once_with('dbbackup', '-o', '.pending-test_backup.dump.gz', '-z')
        mock_write_manifest.assert_called_once_with(settings.BACKUP_FILE_PATH / '.pending-test_backup.dump.gz')

    def test_trustpointbackup_requires_filename(self) -> None:
        """Test trustpointbackup command requires filename."""
        out = StringIO()

        with self.assertRaises(CommandError) as cm:
            call_command('trustpointbackup', stdout=out)

        self.assertIn('--filename', str(cm.exception))

    def test_trustpointbackup_rejects_path_like_filename(self) -> None:
        """The backup command only accepts plain filenames."""
        with self.assertRaises(CommandError) as ctx:
            call_command('trustpointbackup', '--filename=../outside.dump.gz')

        assert 'path separators' in str(ctx.exception)

    @patch('management.management.commands.trustpointbackup.write_backup_manifest')
    @patch('management.management.commands.trustpointbackup.call_command')
    def test_trustpointbackup_restricts_permissions_and_cleans_stale_deletes(
        self, mock_call_command: MagicMock, mock_write_manifest: MagicMock
    ) -> None:
        """New backups are private and old interrupted deletes are cleaned up."""
        backup_path = self.backup_dir / 'backup_current.dump.gz'
        stale = self.backup_dir / f'.deleting-{"a" * 32}-backup_old.dump.gz'
        stale.write_bytes(b'old')
        stale_manifest = backup_manifest_path(self.backup_dir / 'backup_old.dump.gz')
        stale_manifest.write_bytes(b'old manifest')

        def dump(_name, _flag, name, _compress):
            (self.backup_dir / name).write_bytes(b'backup')

        def manifest(path):
            target = backup_manifest_path(path)
            target.write_bytes(b'manifest')
            return target

        mock_call_command.side_effect = dump
        mock_write_manifest.side_effect = manifest
        with patch('management.management.commands.trustpointbackup.time.time', return_value=time.time() + 7200):
            call_command('trustpointbackup', '--filename=backup_current.dump.gz', stdout=StringIO())

        assert not stale.exists()
        assert not stale_manifest.exists()
        assert (self.backup_dir.stat().st_mode & 0o777) == 0o700
        assert (backup_path.stat().st_mode & 0o777) == 0o600
        assert (backup_manifest_path(backup_path).stat().st_mode & 0o777) == 0o600


class TrustpointBackupManifestCommandTest(TestCase):
    """Test suite for trustpointbackup_manifest command."""

    def setUp(self) -> None:
        """Create a temporary backup directory."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.backup_dir = Path(self.temp_dir.name)
        self.backup_file = self.backup_dir / 'sample.dump.gz'
        self.backup_file.write_bytes(b'trustpoint backup payload')

    def tearDown(self) -> None:
        """Clean up temporary backup directory."""
        self.temp_dir.cleanup()

    def test_write_and_verify_manifest(self) -> None:
        """The manifest command writes and verifies the payload digest."""
        out = StringIO()
        with self.settings(BACKUP_FILE_PATH=self.backup_dir):
            call_command('trustpointbackup_manifest', '--filename=sample.dump.gz', stdout=out)
            call_command('trustpointbackup_manifest', '--filename=sample.dump.gz', '--verify', stdout=out)

        assert backup_manifest_path(self.backup_file).is_file()
        output = out.getvalue()
        assert 'Backup manifest written' in output
        assert 'Backup manifest verified' in output

    def test_verify_rejects_modified_payload(self) -> None:
        """Manifest verification fails if the backup payload changes."""
        with self.settings(BACKUP_FILE_PATH=self.backup_dir):
            call_command('trustpointbackup_manifest', '--filename=sample.dump.gz')
            self.backup_file.write_bytes(b'tampered payload')

            with self.assertRaises(CommandError) as ctx:
                call_command('trustpointbackup_manifest', '--filename=sample.dump.gz', '--verify')

        assert 'SHA-256 does not match' in str(ctx.exception)

    def test_rejects_path_like_filename(self) -> None:
        """The manifest command only accepts plain filenames."""
        with self.assertRaises(CommandError) as ctx:
            call_command('trustpointbackup_manifest', '--filename=../outside.dump.gz')

        assert 'path separators' in str(ctx.exception)

    def test_manifest_created_at_uses_payload_mtime(self) -> None:
        """Recreating a manifest does not make an old payload look new."""
        import json

        old = time.time() - 10 * 86400
        os.utime(self.backup_file, (old, old))
        with self.settings(BACKUP_FILE_PATH=self.backup_dir):
            call_command('trustpointbackup_manifest', '--filename=sample.dump.gz', stdout=StringIO())

        manifest = json.loads(backup_manifest_path(self.backup_file).read_text())
        assert int(datetime.fromisoformat(manifest['created_at']).timestamp()) == int(old)


class UpdateTlsCommandTest(TestCase):
    """Test suite for update_tls command."""

    @patch('management.management.commands.update_tls.subprocess.run')
    @patch('management.management.commands.update_tls.SCRIPT_UPDATE_TLS_SERVER_CREDENTIAL')
    @patch('management.management.commands.update_tls.NGINX_KEY_PATH')
    @patch('management.management.commands.update_tls.NGINX_CERT_PATH')
    @patch('management.management.commands.update_tls.NGINX_CERT_CHAIN_PATH')
    @patch('management.management.commands.update_tls.ActiveTrustpointTlsServerCredentialModel')
    def test_update_tls_success(
        self,
        mock_active_tls: MagicMock,
        mock_chain_path: MagicMock,
        mock_cert_path: MagicMock,
        mock_key_path: MagicMock,
        mock_script_constant: MagicMock,
        mock_subprocess: MagicMock,
    ) -> None:
        """Test update_tls command successful execution."""
        # Setup credential model
        mock_credential = Mock()
        mock_credential.get_private_key_serializer().as_pkcs8_pem.return_value = b'test_key'
        mock_credential.get_certificate_serializer().as_pem.return_value = b'test_cert'
        mock_credential.get_certificate_chain_serializer().as_pem.return_value = b'test_chain'
        mock_credential.get_certificate().fingerprint.return_value = b'\x00\x01\x02\x03' * 8  # 32 bytes

        mock_active = Mock()
        mock_active.credential = mock_credential
        mock_active_tls.objects.select_for_update.return_value.get.return_value = mock_active

        # Mock Path for script
        mock_script_path = Mock()
        mock_script_path.exists.return_value = True
        mock_script_path.is_file.return_value = True
        mock_script_constant.resolve.return_value = mock_script_path

        # Mock subprocess
        mock_result = Mock()
        mock_result.returncode = 0
        mock_subprocess.return_value = mock_result

        out = StringIO()
        call_command('update_tls', stdout=out)

        # Verify file writes
        mock_key_path.write_text.assert_called_once()
        mock_cert_path.write_text.assert_called_once()

    @patch('management.management.commands.update_tls.ActiveTrustpointTlsServerCredentialModel')
    def test_update_tls_no_credential(self, mock_active_tls: MagicMock) -> None:
        """Test update_tls command when no active credential exists."""
        from django.core.exceptions import ObjectDoesNotExist

        mock_active_tls.objects.select_for_update.return_value.get.side_effect = ObjectDoesNotExist

        with self.assertRaises(CommandError) as cm:
            call_command('update_tls')

        self.assertIn('not found', str(cm.exception).lower())

    @patch('management.management.commands.update_tls.subprocess.run')
    @patch('management.management.commands.update_tls.SCRIPT_UPDATE_TLS_SERVER_CREDENTIAL')
    @patch('management.management.commands.update_tls.NGINX_KEY_PATH')
    @patch('management.management.commands.update_tls.NGINX_CERT_PATH')
    @patch('management.management.commands.update_tls.NGINX_CERT_CHAIN_PATH')
    @patch('management.management.commands.update_tls.ActiveTrustpointTlsServerCredentialModel')
    def test_update_tls_script_failure(
        self,
        mock_active_tls: MagicMock,
        mock_chain_path: MagicMock,
        mock_cert_path: MagicMock,
        mock_key_path: MagicMock,
        mock_script_constant: MagicMock,
        mock_subprocess: MagicMock,
    ) -> None:
        """Test update_tls command when subprocess script fails."""
        # Setup credential model
        mock_credential = Mock()
        mock_credential.get_private_key_serializer().as_pkcs8_pem.return_value = b'test_key'
        mock_credential.get_certificate_serializer().as_pem.return_value = b'test_cert'
        mock_credential.get_certificate_chain_serializer().as_pem.return_value = b'test_chain'
        mock_credential.get_certificate().fingerprint.return_value = b'\x00\x01\x02\x03' * 8  # 32 bytes

        mock_active = Mock()
        mock_active.credential = mock_credential
        mock_active_tls.objects.select_for_update.return_value.get.return_value = mock_active

        # Mock Path for script
        mock_script_path = Mock()
        mock_script_path.exists.return_value = True
        mock_script_path.is_file.return_value = True
        mock_script_constant.resolve.return_value = mock_script_path

        # Mock subprocess failure
        mock_result = Mock()
        mock_result.returncode = 1
        mock_result.stdout = 'error output'
        mock_result.stderr = 'error details'
        mock_subprocess.return_value = mock_result

        out = StringIO()
        with self.assertRaises(CommandError):
            call_command('update_tls', stdout=out)

        self.assertNotIn('successful', out.getvalue().lower())


class ManagePyOverrideTest(TestCase):
    """Test suite for managepy_override module."""

    @patch('management.management.managepy_override.execute_from_command_line')
    def test_override_makemigrations_function(self, mock_execute: MagicMock) -> None:
        """Test override_makemigrations function exists and is callable."""
        from management.management.managepy_override import override_makemigrations

        # Verify function exists and is callable
        self.assertTrue(callable(override_makemigrations))

        # Call it with required arguments
        override_makemigrations(['manage.py', 'makemigrations'])

        # Verify execute_from_command_line was called
        mock_execute.assert_called_once()

    def test_managepy_override_imports(self) -> None:
        """Test that managepy_override module can be imported."""
        try:
            from management.management import managepy_override
            from management.management.managepy_override import override_makemigrations

            self.assertIsNotNone(managepy_override)
            self.assertIsNotNone(override_makemigrations)
        except ImportError as e:
            self.fail(f'Failed to import managepy_override: {e}')


class NotificationCommandImportTest(TestCase):
    """Importing a notification command must not query the database."""

    def test_import_does_not_create_notification_status(self) -> None:
        """Test that the NEW status is looked up when the command runs, not on import."""
        module = 'management.management.commands.check_non_onboarded_devices'
        sys.modules.pop(module, None)
        with patch(
            'management.models.NotificationStatus.objects.get_or_create',
            return_value=(Mock(), False),
        ) as mock_get_or_create:
            importlib.import_module(module)
        mock_get_or_create.assert_not_called()

    def test_non_onboarded_device_without_domain(self) -> None:
        """Test that a pending device with no domain still gets a notification."""
        from devices.models import DeviceModel  # noqa: PLC0415
        from onboarding.models import OnboardingConfigModel, OnboardingProtocol  # noqa: PLC0415

        from management.models import NotificationModel  # noqa: PLC0415

        onboarding_config = OnboardingConfigModel.objects.create(onboarding_protocol=OnboardingProtocol.MANUAL)
        device = DeviceModel.objects.create(
            common_name='no-domain-device',
            serial_number='SN-NO-DOMAIN',
            domain=None,
            onboarding_config=onboarding_config,
        )

        call_command('check_non_onboarded_devices', stdout=StringIO())

        self.assertTrue(NotificationModel.objects.filter(event='DEVICE_NOT_ONBOARDED', device=device).exists())
