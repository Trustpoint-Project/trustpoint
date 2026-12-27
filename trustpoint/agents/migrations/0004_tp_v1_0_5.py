# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('agents', '0003_tp_v1_0_5'),
    ]

    operations = [
        migrations.AlterField(
            model_name='agentassignedprofile',
            name='last_observed_spiffe_id',
            field=models.CharField(
                blank=True,
                default='',
                help_text='SPIFFE ID the service reported serving.',
                max_length=777,
                verbose_name='Last Observed SPIFFE ID',
            ),
        ),
    ]
