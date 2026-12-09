# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('users', '0009_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='trustpointuser',
            name='api_token_version',
            field=models.PositiveIntegerField(default=0, editable=False),
        ),
        migrations.AddField(
            model_name='trustpointuser',
            name='oidc_lifecycle_observed_at',
            field=models.DateTimeField(editable=False, null=True),
        ),
    ]
