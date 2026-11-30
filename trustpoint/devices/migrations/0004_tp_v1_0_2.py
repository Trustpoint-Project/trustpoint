# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('devices', '0003_tp_v1_0_2'),
        ('pki', '0004_tp_v1_0_2'),
    ]

    operations = [
        migrations.AddField(
            model_name='opcuagdspushconfig',
            name='opc_gds_push_certificate_groups',
            field=models.JSONField(
                blank=True,
                default=list,
                help_text='Certificate groups and certificate types last discovered from the OPC UA server.',
                verbose_name='Discovered Certificate Groups',
            ),
        ),
        migrations.AddField(
            model_name='opcuagdspushconfig',
            name='opc_gds_push_group_profile_overrides',
            field=models.JSONField(
                blank=True,
                default=dict,
                help_text='Optional default certificate profile per certificate group.',
                verbose_name='Group Certificate Profile Overrides',
            ),
        ),
        migrations.AddField(
            model_name='opcuagdspushconfig',
            name='opc_gds_push_https_endpoint_url',
            field=models.CharField(
                blank=True,
                default='',
                help_text='Optional HTTPS URL used to verify an activated HTTPS server certificate.',
                max_length=255,
                verbose_name='HTTPS Endpoint URL',
            ),
        ),
        migrations.CreateModel(
            name='GdsPushCertificateMapping',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('certificate_group_id', models.CharField(max_length=255, verbose_name='Certificate Group NodeId')),
                (
                    'certificate_group_name',
                    models.CharField(default='', max_length=255, verbose_name='Certificate Group'),
                ),
                ('certificate_type_id', models.CharField(max_length=255, verbose_name='Certificate Type NodeId')),
                (
                    'certificate_type_name',
                    models.CharField(blank=True, default='', max_length=255, verbose_name='Certificate Type'),
                ),
                ('enabled', models.BooleanField(default=True, verbose_name='Enabled')),
                (
                    'deployment_status',
                    models.CharField(
                        choices=[
                            ('unknown', 'Unknown'),
                            ('pending', 'Pending activation'),
                            ('deployed', 'Deployed and verified'),
                            ('unverified', 'Applied but not verified'),
                            ('failed', 'Failed'),
                        ],
                        default='unknown',
                        max_length=16,
                        verbose_name='Deployment Status',
                    ),
                ),
                ('last_message', models.TextField(blank=True, default='', verbose_name='Last Message')),
                (
                    'last_certificate_fingerprint',
                    models.CharField(blank=True, default='', max_length=64, verbose_name='Last Certificate SHA-256'),
                ),
                ('last_deployed_at', models.DateTimeField(blank=True, null=True, verbose_name='Last Deployed')),
                ('last_verified_at', models.DateTimeField(blank=True, null=True, verbose_name='Last Verified')),
                (
                    'device',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='gds_push_certificate_mappings',
                        to='devices.devicemodel',
                    ),
                ),
                (
                    'issued_credential',
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='gds_push_certificate_mapping',
                        to='pki.issuedcredentialmodel',
                    ),
                ),
                (
                    'last_issued_credential',
                    models.ForeignKey(
                        blank=True,
                        help_text='Most recent Application Credential created by a mapped GDS Push renewal.',
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name='+',
                        to='pki.issuedcredentialmodel',
                    ),
                ),
                (
                    'profile_override',
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name='+',
                        to='pki.certificateprofilemodel',
                        verbose_name='Certificate Profile Override',
                    ),
                ),
            ],
            options={
                'constraints': [
                    models.UniqueConstraint(
                        fields=('device', 'certificate_group_id', 'certificate_type_id'),
                        name='unique_gds_push_certificate_slot_mapping',
                    )
                ],
            },
        ),
    ]
