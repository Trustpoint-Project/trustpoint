# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('web_ui_automation', '0001_tp_v1_0_4'),
    ]

    operations = [
        migrations.AddField(
            model_name='webuiautomationdevice',
            name='verification_url',
            field=models.URLField(blank=True, help_text='HTTPS endpoint that serves the renewed certificate. Leave blank to use the base URL.', validators=[django.core.validators.URLValidator(schemes=['https'])], verbose_name='Certificate Verification URL'),
        ),
        migrations.AddField(
            model_name='webuiautomationjob',
            name='configuration_checksum',
            field=models.CharField(blank=True, max_length=64, verbose_name='Configuration Checksum'),
        ),
        migrations.AlterField(
            model_name='webuiautomationdevice',
            name='base_url',
            field=models.URLField(help_text='Base URL of the device management interface, e.g. https://192.168.1.10:8443.', validators=[django.core.validators.URLValidator(schemes=['https'])], verbose_name='Base URL'),
        ),
    ]
