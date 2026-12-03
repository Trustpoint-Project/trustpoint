# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('mcp_api', '0001_tp_v1_0_4'),
    ]

    operations = [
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
