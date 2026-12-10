# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URL configuration for Management App API endpoints.

Defines routes that map API requests to their corresponding viewsets and views.
"""

from rest_framework.routers import DefaultRouter

from management.views.audit_log import AuditLogViewSet
from management.views.backup import BackupFileViewSet, BackupViewSet
from management.views.capabilities import CapabilitiesViewSet
from management.views.health import HealthViewSet
from management.views.logging import LoggingViewSet
from management.views.notification_api import NotificationViewSet
from management.views.organization_api import OrganizationViewSet
from management.views.role_management import RoleViewSet
from management.views.service_account_api import ServiceAccountViewSet
from management.views.tls import TlsViewSet
from management.views.user_management import UserViewSet

router = DefaultRouter()
router.register(r'audit-logs', AuditLogViewSet, basename='audit-log')
router.register(r'backups', BackupViewSet, basename='backup')
router.register(r'backup-files', BackupFileViewSet, basename='backup-file')
router.register(r'capabilities', CapabilitiesViewSet, basename='capabilities')
router.register(r'logging', LoggingViewSet, basename='logging')
router.register(r'notifications', NotificationViewSet, basename='notification')
router.register(r'organizations', OrganizationViewSet, basename='organization')
router.register(r'service-accounts', ServiceAccountViewSet, basename='service-account')
router.register(r'tls', TlsViewSet, basename='tls')
router.register(r'users', UserViewSet, basename='users')
router.register(r'roles', RoleViewSet, basename='roles')
router.register(r'health', HealthViewSet, basename='health')

urlpatterns = router.urls
