# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ('users', '0007_tp_v1_0_4'),
    ]

    operations = [
        migrations.RemoveField(
            model_name='oidcbrowsersession',
            name='issued_at',
        ),
        migrations.RemoveField(
            model_name='oidclogoutevent',
            name='issued_at',
        ),
    ]
