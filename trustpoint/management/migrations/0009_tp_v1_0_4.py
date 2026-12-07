# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('management', '0008_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='oidcauthenticationconfig',
            name='groups_claim',
            field=models.CharField(blank=True, default='groups', help_text='ID token claim that carries the identity provider group names.', max_length=255, verbose_name='Groups claim'),
        ),
        migrations.AddField(
            model_name='oidcauthenticationconfig',
            name='role_mapping',
            field=models.JSONField(blank=True, default=dict, help_text='Identity provider group name to Trustpoint role name. An empty mapping keeps the role assigned in Trustpoint; otherwise a login must match exactly one mapped role.', verbose_name='Role mapping'),
        ),
    ]
