# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0008_tp_v1_0_4'),
    ]

    operations = [
        migrations.AlterModelOptions(
            name='crlmodel',
            options={
                'ordering': ['-this_update', '-pk'],
                'verbose_name': 'Certificate Revocation List',
                'verbose_name_plural': 'Certificate Revocation Lists',
            },
        ),
    ]
