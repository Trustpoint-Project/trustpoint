# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
import mcp_api.constants
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='McpOAuthClient',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('client_id', models.CharField(max_length=64, unique=True)),
                ('client_name', models.CharField(blank=True, max_length=100)),
                ('redirect_uris', models.JSONField(default=list)),
                ('created_at', models.DateTimeField(auto_now_add=True, db_index=True)),
                ('last_used_at', models.DateTimeField(blank=True, db_index=True, null=True)),
            ],
            options={
                'verbose_name': 'MCP OAuth client',
                'verbose_name_plural': 'MCP OAuth clients',
            },
        ),
        migrations.CreateModel(
            name='McpAuthorizationCode',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('code_hash', models.CharField(max_length=64, unique=True)),
                ('redirect_uri', models.CharField(max_length=500)),
                ('code_challenge', models.CharField(max_length=128)),
                ('resource', models.CharField(max_length=500)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('expires_at', models.DateTimeField(db_index=True)),
                ('used_at', models.DateTimeField(blank=True, null=True)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL)),
                (
                    'client',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='authorization_codes',
                        to='mcp_api.mcpoauthclient',
                    ),
                ),
            ],
            options={
                'verbose_name': 'MCP authorization code',
                'verbose_name_plural': 'MCP authorization codes',
            },
        ),
        migrations.CreateModel(
            name='McpServerConfig',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                (
                    'enabled',
                    models.BooleanField(
                        default=False,
                        help_text='Exposes the read-only MCP endpoint. Disabled by default.',
                        verbose_name='Enable MCP server',
                    ),
                ),
                (
                    'enabled_categories',
                    models.JSONField(
                        blank=True,
                        default=mcp_api.constants.default_enabled_categories,
                        help_text='Only tools from the selected categories are advertised and executed.',
                        verbose_name='Permitted tool categories',
                    ),
                ),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'verbose_name': 'MCP server configuration',
                'verbose_name_plural': 'MCP server configuration',
                'constraints': [models.CheckConstraint(condition=models.Q(('pk', 1)), name='mcp_config_singleton')],
            },
        ),
        migrations.CreateModel(
            name='McpUserRevocation',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('epoch', models.PositiveIntegerField(default=0)),
                (
                    'user',
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='mcp_revocation',
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                'verbose_name': 'MCP user revocation',
                'verbose_name_plural': 'MCP user revocations',
            },
        ),
        migrations.CreateModel(
            name='McpRefreshTokenUse',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('jti', models.CharField(max_length=255, unique=True)),
                ('expires_at', models.DateTimeField(db_index=True)),
            ],
            options={
                'verbose_name': 'MCP refresh token use',
                'verbose_name_plural': 'MCP refresh token uses',
            },
        ),
    ]
