# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('pki', '0012_tp_v1_0_5'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name='carollovermodel',
            name='baseline_bundle_sequences',
            field=models.JSONField(
                blank=True,
                default=dict,
                help_text='Bundle sequence per trust domain when preparation started.',
                verbose_name='Baseline Bundle Sequences',
            ),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='emergency_removal_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='emergency_removal_by',
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+',
                to=settings.AUTH_USER_MODEL,
            ),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='emergency_removal_reason',
            field=models.TextField(blank=True, default=''),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='unmanaged_consumers_confirmed_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='carollovermodel',
            name='unmanaged_consumers_confirmed_by',
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+',
                to=settings.AUTH_USER_MODEL,
            ),
        ),
    ]
