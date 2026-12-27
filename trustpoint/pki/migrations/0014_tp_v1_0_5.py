# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('pki', '0013_tp_v1_0_5'),
    ]

    operations = [
        migrations.AddField(
            model_name='domainmodel',
            name='bundle_published_at',
            field=models.DateTimeField(editable=False, null=True),
        ),
    ]
