# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URL configuration for Device API endpoints.

Defines routes that map API requests to their corresponding viewsets and views.
"""

from rest_framework.routers import DefaultRouter

from .views import DeviceViewSet
from .views.gds_push_api import GdsPushCertificateMappingViewSet

router = DefaultRouter()
router.register(r'devices', DeviceViewSet, basename='device')
router.register(r'gds-push-mappings', GdsPushCertificateMappingViewSet, basename='gds-push-mapping')

urlpatterns = router.urls
