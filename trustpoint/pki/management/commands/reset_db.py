# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management command to reset the database and migrations."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

import psycopg
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import BaseCommand, CommandError, call_command
from django.db import connections

from management.management.managepy_override import _add_copyright_headers, _check_migration_name_duplicates
from management.models import AppVersion
from management.models.organization import OrganizationModel

if TYPE_CHECKING:
    from django.core.management.base import CommandParser

ENGINE_SQLITE = 'django.db.backends.sqlite3'
ENGINE_POSTGRESQL = 'django.db.backends.postgresql'


class Command(BaseCommand):
    """Management command to reset the database and migrations."""

    help = (
        'Resets the configured database using the existing migrations. '
        'Creates a superuser unless --no-user is provided.'
    )

    def add_arguments(self, parser: CommandParser) -> None:
        """Adds command arguments/options."""
        parser.add_argument('--add', action='store_true', help='Add demo domains and devices after reset.')
        parser.add_argument('--force', action='store_true', help='Force database reset without prompt.')
        parser.add_argument('--no-user', action='store_true', help='Skip superuser creation.')
        parser.add_argument(
            '--keep-all-migrations',
            action='store_true',
            help='Compatibility option: migrations are preserved by default.',
        )
        parser.add_argument(
            '--initial-migrations',
            action='store_true',
            help='Regenerate all initial migrations for a disposable development database; deletes migration history.',
        )

    def handle(self, *_args: tuple[str], **options: dict[str, str]) -> None:
        """Executes the command."""
        regenerate = bool(options.get('initial_migrations'))
        if regenerate and options.get('keep_all_migrations'):
            raise CommandError('--initial-migrations cannot be combined with --keep-all-migrations.')

        # Confirm database reset
        if not options.get('force'):
            warning = 'WARNING: This will delete the configured database.'
            if regenerate:
                warning += ' It will also delete and regenerate all migration files.'
            self.stdout.write(warning)
            answer = input('Are you sure you want to continue? (y/N): ').strip().lower()
            if answer not in ('y', 'yes'):
                self.stdout.write('Aborted.')
                return

        # Migration names do not identify disposable history: a versioned file
        # can contain data conversion or be referenced by a squash's replaces.
        do_makemigrations = regenerate
        base_path = Path(__file__).resolve().parent.parent.parent.parent
        if do_makemigrations:
            self.stdout.write('Removing migration files...')
            self._remove_migration_files(base_path, keep_established=False)
        else:
            self.stdout.write('Keeping existing migration files.')

        # Reset database depending on engine
        engine = settings.DATABASES['default']['ENGINE']
        if engine == ENGINE_SQLITE:
            self._reset_sqlite(base_path)
        elif engine == ENGINE_POSTGRESQL:
            self._reset_postgresql()
        else:
            self.stderr.write(f'Database engine {engine} is not supported by this command.')
            return

        # Run migrations
        if do_makemigrations:
            migration_name = 'tp_v' + settings.APP_VERSION.replace('.', '_')
            if options.get('initial_migrations'):
                migration_name = 'initial'
            self.stdout.write('Running makemigrations...')
            call_command('makemigrations', '--no-header', name=migration_name)
            _check_migration_name_duplicates(migration_name, base_path)
            _add_copyright_headers(migration_name, base_path)
        self.stdout.write('Running migrate...')
        call_command('migrate')
        call_command('create_builtin_groups')

        # Add default models for development server
        if engine == ENGINE_SQLITE:
            self.stdout.write('Adding default models for development server...')
            AppVersion.objects.get_or_create(version=settings.APP_VERSION)
            # Add default certificate profiles
            call_command('create_default_cert_profiles')
            # Add default agent profile definitions
            call_command('create_default_agent_profile_definitions')
            call_command('create_default_web_ui_profile_definitions')
            call_command('seed_discovery_ports')

        # Create organization
        call_command('create_organization')
        org = OrganizationModel.objects.get(pk=1)

        # Create superuser if needed
        if not options.get('no_user'):
            self.stdout.write('Creating superuser...')
            user = get_user_model()
            user.objects.create_superuser(
                username='admin',
                password='testing321',
                organization=org,
            )
            self.stdout.write('Superuser created:')
            self.stdout.write('  Username: admin')
            self.stdout.write('  Password: testing321')

        self.stdout.write('Database reset complete.')

        # Add demo domains and devices
        if options.get('add'):
            call_command('add_domains_and_devices')

    def _remove_migration_files(self, base_path: Path, *_args: tuple, keep_established: bool) -> None:
        """Removes all Django migration files."""
        current_version_py_id = settings.APP_VERSION.replace('.', '_')
        for root, _dirs, files in os.walk(base_path):
            if 'migrations' in root:
                for file in files:
                    if (file.endswith('.py') and file != '__init__.py') or file.endswith('.pyc'):
                        if keep_established and (
                            ('_tp_v' in file and current_version_py_id not in file) or 'initial' in file
                        ):
                            continue
                        try:
                            Path(Path(root) / file).unlink()
                        except Exception as e:  # noqa: BLE001
                            self.stderr.write(f'Error removing {file}: {e}')

    def _reset_sqlite(self, _base_path: Path) -> None:
        """Delete the configured SQLite file, including a custom development path."""
        db_path = Path(connections['default'].settings_dict['NAME'])
        if db_path.exists():
            try:
                connections.close_all()
                Path(db_path).unlink()
                self.stdout.write('SQLite database file deleted.')
            except Exception as e:
                self.stderr.write(f'Error deleting SQLite database file: {e}')
                self.stderr.write('Is it still open in another program?')
                raise
        else:
            self.stdout.write('No SQLite database file found.')

    def _reset_postgresql(self) -> None:
        """Drops and recreates the PostgreSQL database."""
        db_config = settings.DATABASES['default']
        db_name = db_config['NAME']
        db_user = db_config['USER']
        db_password = db_config['PASSWORD']
        db_host = db_config['HOST']
        db_port = db_config['PORT']

        self.stdout.write(f"Resetting PostgreSQL database '{db_name}'...")

        connections.close_all()

        try:
            # Connect to the default 'postgres' database to issue drop/create commands
            conn = psycopg.connect(
                dbname='postgres',
                user=db_user,
                password=db_password,
                host=db_host,
                port=db_port,
                autocommit=True,
            )
            cur = conn.cursor()

            # Terminate existing connections to the target database
            self.stdout.write('Terminating existing connections...')
            cur.execute(
                """
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE datname = %s
                AND pid <> pg_backend_pid();
                """,
                (db_name,),
            )

            # Drop the database if it exists
            self.stdout.write('Dropping database...')
            cur.execute(f'DROP DATABASE IF EXISTS {db_name};')

            # Recreate the database owned by the specified user
            self.stdout.write('Creating database...')
            cur.execute(f'CREATE DATABASE {db_name} OWNER {db_user};')

            cur.close()
            conn.close()
            self.stdout.write('PostgreSQL database reset successfully.')

        except Exception as e:  # noqa: BLE001
            self.stderr.write(f'Error resetting PostgreSQL database: {e}')
