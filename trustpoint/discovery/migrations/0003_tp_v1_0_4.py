# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('discovery', '0002_tp_v1_0_1'),
    ]

    operations = [
        migrations.AddField(
            model_name='discoveryscan',
            name='failed_hosts',
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AddField(
            model_name='discoveryscan',
            name='outcome',
            field=models.CharField(
                blank=True,
                choices=[
                    ('complete', 'Complete'),
                    ('partial', 'Partially complete'),
                    ('failed', 'Failed'),
                    ('cancelled', 'Cancelled'),
                ],
                max_length=10,
            ),
        ),
    ]
