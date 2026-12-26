# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('workflows2', '0002_tp_v1_0_1'),
    ]

    operations = [
        migrations.AddField(
            model_name='workflow2definition',
            name='shortcut_key',
            field=models.CharField(blank=True, editable=False, max_length=160, null=True, unique=True),
        ),
    ]
