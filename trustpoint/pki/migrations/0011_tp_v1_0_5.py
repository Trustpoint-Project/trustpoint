# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0010_tp_v1_0_5'),
    ]

    operations = [
        migrations.AddField(
            model_name='issuedcredentialmodel',
            name='renewed_from',
            field=models.ForeignKey(
                blank=True,
                help_text='Previous credential explicitly replaced by this renewal.',
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='renewals',
                to='pki.issuedcredentialmodel',
                verbose_name='Renewed from',
            ),
        ),
    ]
