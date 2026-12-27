# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('agents', '0002_tp_v1_0_1'),
    ]

    operations = [
        migrations.AddField(
            model_name='agentassignedprofile',
            name='last_observed_certificate_fingerprint',
            field=models.CharField(
                blank=True,
                default='',
                help_text='SHA-256 fingerprint of the installed or served certificate.',
                max_length=64,
                verbose_name='Last Observed Certificate Fingerprint',
            ),
        ),
        migrations.AddField(
            model_name='agentassignedprofile',
            name='last_observed_spiffe_id',
            field=models.CharField(
                blank=True,
                default='',
                help_text='SPIFFE ID from the installed or served certificate.',
                max_length=777,
                verbose_name='Last Observed SPIFFE ID',
            ),
        ),
        migrations.AddField(
            model_name='agentassignedprofile',
            name='last_reload_verified',
            field=models.BooleanField(
                blank=True,
                help_text='Whether the service serves the renewed certificate. Leave unset if the reload was not checked.',
                null=True,
                verbose_name='Last Reload Verified',
            ),
        ),
        migrations.AddField(
            model_name='agentassignedprofile',
            name='last_trust_bundle_sequences',
            field=models.JSONField(
                blank=True,
                default=dict,
                help_text='Installed trust bundle sequence per trust domain reported by the agent.',
                verbose_name='Last Trust Bundle Sequences',
            ),
        ),
    ]
