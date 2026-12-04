# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

r"""Creates EST devices for enrollment performance tests.

The command reuses the CAs and domains created by ``create_protocol_test_env`` and adds a
configurable number of devices that authenticate with EST username/password. Devices are
created idempotently, so repeated runs reuse the same set. The resulting device list is
written to stdout as JSON so a load generator outside the container can consume it.

Example::

    docker exec -u www-data trustpoint sh -lc \\
        'cd /var/www/html/trustpoint && .venv/bin/python trustpoint/manage.py \\
        perf_seed_est --devices 100 --algorithm ec'
"""

from __future__ import annotations

import contextlib
import io
import json
from typing import TYPE_CHECKING

from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError

from devices.models import DeviceModel
from onboarding.models import NoOnboardingConfigModel, NoOnboardingPkiProtocol
from pki.models import DomainModel

if TYPE_CHECKING:
    from argparse import ArgumentParser
    from typing import Any

# These domains are created by create_protocol_test_env and bind a CA with the matching algorithm.
ALGORITHM_DOMAINS = {
    'ec': 'protocoltest-est',
    'rsa': 'protocoltest-rest',
}

DEFAULT_DEVICES = 100
DEFAULT_PASSWORD = 'perf-est-secret'  # noqa: S105
CERT_PROFILE = 'tls_server'


class Command(BaseCommand):
    """Creates a set of no-onboarding EST devices in a protocol test domain."""

    help = 'Creates EST devices for enrollment performance tests and prints them as JSON.'

    def add_arguments(self, parser: ArgumentParser) -> None:
        """Adds the command line arguments.

        Args:
            parser: The argument parser to add the arguments to.
        """
        parser.add_argument('--devices', type=int, default=DEFAULT_DEVICES, help='Number of devices to create.')
        parser.add_argument('--algorithm', choices=tuple(ALGORITHM_DOMAINS), default='ec', help='CA key algorithm.')
        parser.add_argument('--prefix', default='perf-est', help='Common name prefix for the devices.')
        parser.add_argument('--password', default=DEFAULT_PASSWORD, help='Shared EST password for all devices.')

    def handle(self, *_args: Any, **options: Any) -> None:
        """Creates the devices and writes the load test description to stdout.

        Args:
            _args: Additional positional arguments (unused).
            options: The parsed command line arguments.

        Raises:
            CommandError: If the device count is invalid or the domain is missing.
        """
        count: int = options['devices']
        prefix: str = options['prefix']
        password: str = options['password']
        algorithm: str = options['algorithm']

        if count < 1:
            msg = '--devices must be at least 1.'
            raise CommandError(msg)

        # Silence the setup command, including nested call_command output, so stdout stays JSON.
        with contextlib.redirect_stdout(io.StringIO()):
            call_command('create_protocol_test_env', stdout=io.StringIO())

        domain_name = ALGORITHM_DOMAINS[algorithm]
        try:
            domain = DomainModel.objects.get(unique_name=domain_name)
        except DomainModel.DoesNotExist as exc:
            msg = f'Domain "{domain_name}" was not created.'
            raise CommandError(msg) from exc

        devices = [
            self._get_or_create_device(f'{prefix}-{index:04d}', domain, password) for index in range(1, count + 1)
        ]

        self.stdout.write(
            json.dumps(
                {
                    'domain': domain.unique_name,
                    'cert_profile': CERT_PROFILE,
                    'key_algorithm': algorithm,
                    'password': password,
                    'est_path': f'/.well-known/est/{domain.unique_name}/{CERT_PROFILE}/simpleenroll',
                    'devices': devices,
                }
            )
        )

    @staticmethod
    def _get_or_create_device(common_name: str, domain: DomainModel, password: str) -> str:
        """Returns the device common name, creating or updating the device if needed.

        Args:
            common_name: The unique device common name and EST username.
            domain: The domain the device belongs to.
            password: The EST password the device should authenticate with.

        Returns:
            The device common name.

        Raises:
            CommandError: If an existing matching device has no no-onboarding configuration.
        """
        device = DeviceModel.objects.filter(common_name=common_name).first()
        if device is None:
            new_config = NoOnboardingConfigModel(est_password=password)
            new_config.set_pki_protocols([NoOnboardingPkiProtocol.EST_USERNAME_PASSWORD])
            new_config.save()
            DeviceModel.objects.create(
                common_name=common_name,
                serial_number=common_name.upper(),
                domain=domain,
                device_type=DeviceModel.DeviceType.GENERIC_DEVICE,
                no_onboarding_config=new_config,
            )
            return common_name

        existing_config = device.no_onboarding_config
        if existing_config is None:
            msg = f'Device "{common_name}" exists without a no-onboarding configuration.'
            raise CommandError(msg)

        existing_config.est_password = password
        existing_config.set_pki_protocols([NoOnboardingPkiProtocol.EST_USERNAME_PASSWORD])
        existing_config.save()
        if device.domain_id != domain.id:
            device.domain = domain
            device.save(update_fields=['domain'])
        return common_name
