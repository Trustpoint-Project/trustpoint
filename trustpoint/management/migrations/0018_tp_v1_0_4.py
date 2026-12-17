# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('management', '0017_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='backupoptions',
            name='backup_interval_minutes',
            field=models.PositiveIntegerField(
                blank=True,
                help_text='Interval between scheduled backups. Leave empty to disable scheduled backups.',
                null=True,
                validators=[django.core.validators.MinValueValidator(1)],
                verbose_name='Backup interval (minutes)',
            ),
        ),
    ]
