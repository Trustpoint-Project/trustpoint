# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Backup Options Model."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import ValidationError
from django.core.validators import MaxLengthValidator, MinValueValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

from util.encrypted_fields import EncryptedTextField
from util.ssh import validate_ssh_host_key


class BackupJob(models.Model):
    """Accepted backup work and its result, independent of the worker result history."""

    id = models.CharField(max_length=32, primary_key=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    succeeded = models.BooleanField(null=True, default=None)
    filename = models.CharField(max_length=255, blank=True)

    def __str__(self) -> str:
        """Identify the backup job by its queue reference."""
        return str(self.pk)


class BackupOptions(models.Model):
    """A singleton model (we always operate with pk=1) for backup settings.

    We store host/port/user/local_storage, plus either a password or an SSH key.
    """

    class AuthMethod(models.TextChoices):
        """Authentication methods for backup options."""

        PASSWORD = 'password', 'Password'
        SSH_KEY = 'ssh_key', 'SSH Key'

    enable_sftp_storage = models.BooleanField(default=False, verbose_name=_('Use SFTP storage'))
    backup_schedule_enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable scheduled backups'),
        help_text=_('Enable automatic periodic backups.'),
    )
    backup_interval_minutes = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1)],
        verbose_name=_('Backup interval (minutes)'),
        help_text=_('Interval between scheduled backups. Leave empty to disable scheduled backups.'),
    )

    host = models.CharField(max_length=255, verbose_name=_('Host'), blank=True)
    host_key = models.TextField(
        blank=True,
        default='',
        validators=[validate_ssh_host_key],
        verbose_name=_('Server host public key'),
        help_text=_('Verified OpenSSH server public key (key type and Base64 data, with an optional comment).'),
    )
    port = models.PositiveIntegerField(default=2222, verbose_name=_('Port'), blank=True)
    user = models.CharField(max_length=128, verbose_name=_('Username'), blank=True)

    auth_method = models.CharField(
        max_length=10, choices=AuthMethod.choices, default=AuthMethod.PASSWORD, verbose_name=_('Authentication Method')
    )

    password = EncryptedTextField(
        max_length=128,
        validators=[MaxLengthValidator(128)],
        blank=True,
        verbose_name=_('Password'),
        help_text=_('Password for SFTP, encrypted in the database.'),
    )

    private_key = EncryptedTextField(
        blank=True, verbose_name=_('SSH Private Key (PEM format)'), help_text=_('Paste the private key here (PEM).')
    )

    key_passphrase = EncryptedTextField(
        max_length=128,
        validators=[MaxLengthValidator(128)],
        blank=True,
        verbose_name=_('Key Passphrase'),
        help_text=_('Passphrase for the private key, if any.'),
    )

    remote_directory = models.CharField(
        max_length=512,
        blank=True,
        default='/upload/trustpoint/',
        verbose_name=_('Remote Directory'),
        help_text=_('Remote directory (e.g. /backups/) where files should be uploaded. Trailing slash is optional.'),
    )

    class Meta:
        """Meta options for the BackupOptions model."""

        verbose_name = 'Backup Option'

    def __str__(self) -> str:
        """Return a string representation of the backup options."""
        return f'{self.user}@{self.host}:{self.port} ({self.auth_method})'

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Ensure only one instance exists (singleton pattern)."""
        self.full_clean()

        super().save(*args, **kwargs)

    def clean(self) -> None:
        """Prevent the creation of more than one instance and validate the schedule interval."""
        if BackupOptions.objects.exists() and not self.pk:
            msg = 'Only one BackupOptions instance is allowed.'
            raise ValidationError(msg)
        if self.backup_schedule_enabled and not self.backup_interval_minutes:
            raise ValidationError(
                {'backup_interval_minutes': _('An interval is required when scheduled backups are enabled.')}
            )

        return super().clean()
