# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0005_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='camodel',
            name='last_crl_number',
            field=models.PositiveBigIntegerField(
                default=0,
                editable=False,
                help_text='High-water mark so deleting a CRL cannot reuse its number',
                verbose_name='Last Issued CRL Number',
            ),
        ),
    ]
