# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('management', '0012_tp_v1_0_4'),
    ]

    operations = [
        migrations.AlterField(
            model_name='securityconfig',
            name='max_cert_validity_days',
            field=models.PositiveIntegerField(
                blank=True,
                default=None,
                help_text='Maximum validity period in days for application and domain certificates. Other certificate types are not limited. Set to null for no limit.',
                null=True,
            ),
        ),
    ]
