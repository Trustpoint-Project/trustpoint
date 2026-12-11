# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ('agents', '0002_tp_v1_0_1'),
    ]

    operations = [
        migrations.RemoveField(
            model_name='trustpointagent',
            name='capabilities',
        ),
    ]
