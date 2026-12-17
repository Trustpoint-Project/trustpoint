# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('management', '0019_tp_v1_0_4'),
    ]

    operations = [
        migrations.AlterField(
            model_name='securityconfig',
            name='security_mode',
            field=models.CharField(
                choices=[
                    ('0', 'Lab / Custom'),
                    ('1', 'Brownfield Compatible'),
                    ('2', 'Industrial Standard'),
                    ('3', 'Hardened Production'),
                    ('4', 'Critical Infrastructure'),
                    ('5', 'Margo MIAF'),
                ],
                default='1',
                max_length=6,
            ),
        ),
    ]
