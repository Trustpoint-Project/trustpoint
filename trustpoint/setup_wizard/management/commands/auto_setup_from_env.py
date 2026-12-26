# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django management command to auto-configure Trustpoint from environment variables."""

import ipaddress
import os
from pathlib import Path
from typing import Any

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError, connection, transaction
from django.db.models import ProtectedError

from appsecrets.models import (
    AppSecretBackendKind,
    AppSecretBackendModel,
    AppSecretSoftwareConfigModel,
)
from appsecrets.service import clear_app_secret_cache, get_app_secret_service, load_software_kek, software_kek_path
from crypto.models import (
    BackendKind,
    CryptoProviderProfileModel,
    CryptoProviderSoftwareConfigModel,
    SoftwareKeyEncryptionSource,
)
from management.models import AppVersion
from management.nginx_paths import NGINX_CERT_CHAIN_PATH, NGINX_CERT_PATH, NGINX_KEY_PATH
from management.security_change_audit import provider_configuration_changes
from management.tls_files import write_tls_pem_files
from pki.models import CredentialModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from setup_wizard.models import SetupWizardCompletedModel
from setup_wizard.runtime import execute_shell_script
from setup_wizard.tls_credential import TlsServerCredentialGenerator

UPDATE_TLS_NGINX = Path('/etc/trustpoint/wizard/update_tls_nginx.sh')

User = get_user_model()


class Command(BaseCommand):
    """Auto-configure Trustpoint from environment variables."""

    help = 'Auto-configure Trustpoint from environment variables, bypassing the setup wizard'

    def _env_value(self, name: str, *, required: bool = True, default: str | None = None) -> str | None:
        """Get an environment variable value."""
        value = os.getenv(name)
        if value is None or value.strip() == '':
            if required:
                err_msg = f'Required environment variable {name} is not set'
                raise CommandError(err_msg)
            return default
        return value.strip()

    def _env_bool(self, name: str, *, default: bool = False) -> bool:
        """Get a boolean environment variable."""
        raw_value = os.getenv(name)
        if raw_value is None or raw_value.strip() == '':
            return default
        return raw_value.strip().lower() in {'1', 'true', 'yes', 'on'}

    def _admin_password(self) -> str | None:
        """Read a mounted initial password when configured."""
        secret_file = os.getenv('TP_ADMIN_PASSWORD_FILE')
        if not secret_file:
            return self._env_value('TP_ADMIN_PASSWORD')
        try:
            value = Path(secret_file).read_text(encoding='utf-8').strip()
        except (OSError, UnicodeError) as exc:
            msg = 'Could not read TP_ADMIN_PASSWORD_FILE'
            raise CommandError(msg) from exc
        if not value:
            msg = 'TP_ADMIN_PASSWORD_FILE is empty'
            raise CommandError(msg)
        return value

    def _ensure_admin_role(self) -> None:
        """Ensure the Admin role (Group) exists with proper superuser permissions."""
        self.stdout.write('Ensuring Admin role exists...')
        try:
            call_command('create_builtin_groups')
            self.stdout.write(self.style.SUCCESS('Admin role configured'))
        except Exception as e:
            err_msg = f'Failed to create Admin role: {e}'
            raise CommandError(err_msg) from e

    def _create_superuser(self, username: str, password: str, email: str) -> None:
        """Create the superuser account."""
        self.stdout.write('Creating superuser...')
        try:
            if User.objects.filter(username=username).exists():
                self.stdout.write(self.style.WARNING(f'User {username} already exists, skipping creation'))
                return

            User.objects.create_superuser(username=username, email=email, password=password)
            self.stdout.write(self.style.SUCCESS(f'Superuser {username} created successfully'))
        except Exception as e:
            err_msg = f'Failed to create superuser: {e}'
            raise CommandError(err_msg) from e

    def _configure_storage(self) -> None:
        """Configure cryptographic storage backends (crypto + app-secret)."""
        self.stdout.write('Configuring crypto backends...')
        try:
            with provider_configuration_changes(actor=None):
                profile, created = CryptoProviderProfileModel.objects.get_or_create(
                    backend_kind=BackendKind.SOFTWARE,
                    defaults={
                        'active': True,
                        'name': 'trustpoint-software-auto-setup',
                    },
                )
                if not created:
                    profile.active = True
                    profile.save()

                # Resolve the secret before writing the config so a missing deployment secret fails here.
                load_software_kek(allow_development_creation=True)
                software_config, _ = CryptoProviderSoftwareConfigModel.objects.get_or_create(
                    profile=profile,
                    defaults={
                        'encryption_source': SoftwareKeyEncryptionSource.FILE,
                        'encryption_source_ref': software_kek_path(),
                        'allow_exportable_private_keys': True,
                    },
                )
                software_config.save()

                backend = AppSecretBackendModel.get_singleton()
                backend.backend_kind = AppSecretBackendKind.SOFTWARE
                backend.save()

                app_secret_config, _ = AppSecretSoftwareConfigModel.objects.get_or_create(backend=backend)
                app_secret_config.save()

                clear_app_secret_cache()
                get_app_secret_service().ensure_backend_ready()

                self.stdout.write(self.style.SUCCESS('Crypto backends configured'))
        except Exception as e:
            err_msg = f'Failed to configure backends: {e}'
            raise CommandError(err_msg) from e

    def _parse_csv_list(self, value: str | None) -> list[str]:
        """Parse comma-separated values into a list."""
        if not value:
            return []
        return [item.strip() for item in value.split(',') if item.strip()]

    def _generate_tls_credential(
        self,
        ipv4_addresses: list[str],
        ipv6_addresses: list[str],
        dns_names: list[str],
    ) -> CredentialModel:
        """Generate TLS server credential."""
        self.stdout.write('Generating TLS server credential...')
        try:
            parsed_ipv4 = [ipaddress.IPv4Address(addr) for addr in ipv4_addresses]
            parsed_ipv6 = [ipaddress.IPv6Address(addr) for addr in ipv6_addresses]

            generator = TlsServerCredentialGenerator(
                ipv4_addresses=parsed_ipv4,
                ipv6_addresses=parsed_ipv6,
                domain_names=dns_names,
            )
            tls_credential_serializer = generator.generate_tls_server_credential()

            with transaction.atomic():
                credential_model = CredentialModel.save_credential_serializer(
                    credential_serializer=tls_credential_serializer,
                    credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
                )

        except (ValueError, DjangoValidationError, ProtectedError, TypeError) as e:
            err_msg = f'Failed to generate TLS credential: {e}'
            raise CommandError(err_msg) from e
        else:
            self.stdout.write(self.style.SUCCESS('TLS server credential generated'))
            return credential_model

    def _apply_tls_credential(self, credential_model: CredentialModel) -> None:
        """Apply TLS credential to nginx."""
        self.stdout.write('Applying TLS credential...')
        try:
            active_tls, _ = ActiveTrustpointTlsServerCredentialModel.objects.get_or_create(id=1)
            active_tls.credential = credential_model
            active_tls.save()

            self._write_pem_files(credential_model)
            execute_shell_script(UPDATE_TLS_NGINX, 'no_hsm')

            self.stdout.write(self.style.SUCCESS('TLS credential applied'))
        except Exception as e:
            err_msg = f'Failed to apply TLS credential: {e}'
            raise CommandError(err_msg) from e

    @staticmethod
    def _write_pem_files(credential_model: CredentialModel) -> None:
        """Write the TLS credential to the configured Nginx paths."""
        write_tls_pem_files(
            credential_model,
            key_path=NGINX_KEY_PATH,
            cert_path=NGINX_CERT_PATH,
            chain_path=NGINX_CERT_CHAIN_PATH,
        )

    def handle(self, *args: Any, **options: Any) -> None:  # noqa: PLR0915
        """Execute the auto-setup command."""
        del args
        del options

        self.stdout.write(self.style.WARNING('=== Trustpoint Auto-Setup from Environment Variables ==='))

        # Check actual database state, not the operational-mode shortcut
        # SetupWizardCompletedModel.setup_wizard_completed() returns True in operational mode
        # even if setup hasn't actually run
        try:
            setup_completed = SetupWizardCompletedModel.objects.filter(
                pk=SetupWizardCompletedModel.SINGLETON_ID,
                setup_completed_at__isnull=False,
            ).exists()
        except Exception:  # noqa: BLE001
            # Table doesn't exist yet (migrations not run or setup_wizard app not migrated)
            setup_completed = False

        if setup_completed:
            self.stdout.write(self.style.WARNING('Setup wizard already completed, skipping auto-setup'))
            return

        if AppVersion.objects.exists():
            msg = 'The target database already contains a Trustpoint installation. Use Connect Existing instead.'
            raise CommandError(msg)

        try:
            username = self._env_value('TP_ADMIN_USERNAME', required=True)
            password = self._admin_password()
            email = self._env_value('TP_ADMIN_EMAIL', required=False, default='') or ''

            inject_demo_data = self._env_bool('TP_INJECT_DEMO_DATA', default=False)

            tls_ipv4_raw = self._env_value('TP_TLS_IPV4_ADDRESSES', required=False, default='') or ''
            tls_ipv6_raw = self._env_value('TP_TLS_IPV6_ADDRESSES', required=False, default='') or ''
            tls_dns_raw = self._env_value('TP_TLS_DNS_NAMES', required=False, default='') or ''

            tls_ipv4 = self._parse_csv_list(tls_ipv4_raw)
            tls_ipv6 = self._parse_csv_list(tls_ipv6_raw)
            tls_dns = self._parse_csv_list(tls_dns_raw)

            if not tls_ipv4 and not tls_ipv6 and not tls_dns:
                tls_ipv4 = ['127.0.0.1']
                tls_ipv6 = ['::1']
                tls_dns = ['localhost']

            with transaction.atomic():
                if not isinstance(username, str) or not isinstance(password, str):
                    err_msg = 'Username and password must be strings'
                    raise CommandError(err_msg)  # noqa: TRY301

                self._ensure_admin_role()
                self._create_superuser(username, password, email)

                self._configure_storage()

                self.stdout.write('Creating default certificate profiles...')
                call_command('create_default_cert_profiles')
                self.stdout.write(self.style.SUCCESS('Certificate profiles created'))

                self.stdout.write('Creating default agent profile definitions...')
                call_command('create_default_agent_profile_definitions')
                self.stdout.write(self.style.SUCCESS('Agent profile definitions created'))

                if inject_demo_data:
                    self.stdout.write('Injecting demo data...')
                    call_command('add_domains_and_devices')
                    self.stdout.write(self.style.SUCCESS('Demo data injected'))

                self.stdout.write('Executing notifications...')
                call_command('execute_all_notifications')
                self.stdout.write(self.style.SUCCESS('Notifications executed'))

                credential_model = self._generate_tls_credential(tls_ipv4, tls_ipv6, tls_dns)
                self._apply_tls_credential(credential_model)

                # Mark setup as complete
                # Note: setup_wizard migrations are disabled in operational mode,
                # so we need to ensure the table exists first
                with connection.cursor() as cursor:
                    # Create table if it doesn't exist (PostgreSQL syntax)
                    cursor.execute("""
                        CREATE TABLE IF NOT EXISTS setup_wizard_setupwizardcompletedmodel (
                            singleton_id SMALLINT PRIMARY KEY DEFAULT 1,
                            setup_completed_at TIMESTAMPTZ
                        )
                    """)
                    #  Insert or update the completion record
                    cursor.execute("""
                        INSERT INTO setup_wizard_setupwizardcompletedmodel (singleton_id, setup_completed_at)
                        VALUES (1, NOW())
                        ON CONFLICT (singleton_id) DO NOTHING
                    """)

                self.stdout.write(self.style.SUCCESS('Setup marked as complete'))

            self.stdout.write(self.style.SUCCESS('=== Auto-setup completed successfully ==='))

        except CommandError:
            raise
        except (DatabaseError, FileNotFoundError, OSError, ProtectedError, RuntimeError, TypeError, ValueError) as e:
            err_msg = f'Auto-setup failed: {e}'
            raise CommandError(err_msg) from e
