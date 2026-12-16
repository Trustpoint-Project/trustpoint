# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('cmp', '0002_tp_v1_0_1'),
        ('pki', '0005_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='cmptransactionmodel',
            name='owner_credential',
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='cmp_transaction_owner_records',
                to='pki.credentialmodel',
                verbose_name='AOKI Owner Credential',
            ),
        ),
    ]
