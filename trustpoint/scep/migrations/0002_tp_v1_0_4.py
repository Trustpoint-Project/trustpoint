# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0007_tp_v1_0_4'),
        ('scep', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='scepserverconfigmodel',
            name='previous_server_credential',
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+',
                to='pki.credentialmodel',
            ),
        ),
        migrations.AddField(
            model_name='scepserverconfigmodel',
            name='previous_server_credential_until',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
