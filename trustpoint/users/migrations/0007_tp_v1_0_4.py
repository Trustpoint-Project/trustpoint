# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('users', '0006_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='trustpointuser',
            name='oidc_sessions_revoked_at',
            field=models.DateTimeField(editable=False, null=True),
        ),
        migrations.CreateModel(
            name='OidcLogoutEvent',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('provider', models.CharField(max_length=64)),
                ('token_id', models.CharField(max_length=64)),
                ('subject', models.CharField(blank=True, max_length=64)),
                ('sid', models.CharField(blank=True, max_length=64)),
                ('issued_at', models.PositiveBigIntegerField()),
                ('received_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('expires_at', models.DateTimeField(db_index=True)),
            ],
            options={
                'constraints': [
                    models.UniqueConstraint(fields=('provider', 'token_id'), name='unique_oidc_logout_event')
                ],
            },
        ),
        migrations.CreateModel(
            name='OidcBrowserSession',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('provider', models.CharField(max_length=64)),
                ('subject', models.CharField(max_length=64)),
                ('sid', models.CharField(blank=True, max_length=64)),
                ('issued_at', models.PositiveBigIntegerField()),
                ('expires_at', models.DateTimeField(db_index=True)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'indexes': [
                    models.Index(fields=['provider', 'sid'], name='users_oidcb_provide_f264bd_idx'),
                    models.Index(fields=['provider', 'subject'], name='users_oidcb_provide_2b43b6_idx'),
                ],
            },
        ),
    ]
