# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0007_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='domainmodel',
            name='margo_bundle_digest',
            field=models.CharField(default='', editable=False, max_length=64),
        ),
        migrations.AddField(
            model_name='domainmodel',
            name='margo_bundle_sequence',
            field=models.PositiveBigIntegerField(default=0, editable=False),
        ),
    ]
