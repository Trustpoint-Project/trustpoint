# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""ASGI config for trustpoint project.

It exposes the ASGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/5.0/howto/deployment/asgi/
"""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'trustpoint.settings')

application = get_asgi_application()

from workflows2.integrations.management import emit_system_started_once  # noqa: E402

emit_system_started_once(process='asgi')
