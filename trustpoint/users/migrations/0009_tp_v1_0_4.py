# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('auth', '0012_alter_user_first_name_max_length'),
        ('users', '0008_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='oidcbrowsersession',
            name='mapped_role',
            field=models.ForeignKey(
                null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='auth.group'
            ),
        ),
    ]
