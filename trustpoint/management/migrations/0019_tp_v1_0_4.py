# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('management', '0018_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='backupoptions',
            name='backup_schedule_enabled',
            field=models.BooleanField(
                default=False, help_text='Enable automatic periodic backups.', verbose_name='Enable scheduled backups'
            ),
        ),
    ]
