# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.core.validators
import util.encrypted_fields
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('management', '0007_tp_v1_0_4'),
    ]

    operations = [
        migrations.CreateModel(
            name='OidcAuthenticationConfig',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('enabled', models.BooleanField(default=False, verbose_name='Enable single sign-on')),
                (
                    'issuer',
                    models.URLField(
                        blank=True,
                        help_text='Exact issuer identifier of the identity provider, for example https://idp.example.com/realms/trustpoint.',
                        max_length=255,
                        verbose_name='Issuer',
                    ),
                ),
                ('client_id', models.CharField(blank=True, max_length=255, verbose_name='Client ID')),
                (
                    'client_secret',
                    util.encrypted_fields.EncryptedTextField(
                        blank=True,
                        max_length=1024,
                        validators=[django.core.validators.MaxLengthValidator(1024)],
                        verbose_name='Client secret',
                    ),
                ),
                (
                    'scopes',
                    models.CharField(
                        default='openid email',
                        help_text='OpenID Connect scopes requested at login. Must contain openid.',
                        max_length=255,
                        verbose_name='Scopes',
                    ),
                ),
                ('last_updated', models.DateTimeField(auto_now=True)),
                (
                    'groups_claim',
                    models.CharField(
                        blank=True,
                        default='groups',
                        help_text='ID token claim that carries the identity provider group names.',
                        max_length=255,
                        verbose_name='Groups claim',
                    ),
                ),
                (
                    'role_mapping',
                    models.JSONField(
                        blank=True,
                        default=dict,
                        help_text='Identity provider group name to Trustpoint role name. An empty mapping keeps the role assigned in Trustpoint; otherwise a login must match exactly one mapped role.',
                        verbose_name='Role mapping',
                    ),
                ),
            ],
            options={
                'verbose_name': 'Single sign-on configuration',
                'verbose_name_plural': 'Single sign-on configuration',
            },
        ),
    ]
