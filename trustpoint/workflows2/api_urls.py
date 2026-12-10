# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""API routes for Workflow 2 DRF endpoints."""

from rest_framework.routers import DefaultRouter

from workflows2.api_views import (
    Workflow2ApprovalViewSet,
    Workflow2DefinitionViewSet,
    Workflow2InstanceViewSet,
    Workflow2RunViewSet,
)

router = DefaultRouter()
router.register(r'workflow2-definitions', Workflow2DefinitionViewSet, basename='workflow2-definition')
router.register(r'workflow2-runs', Workflow2RunViewSet, basename='workflow2-run')
router.register(r'workflow2-instances', Workflow2InstanceViewSet, basename='workflow2-instance')
router.register(r'workflow2-approvals', Workflow2ApprovalViewSet, basename='workflow2-approval')

urlpatterns = router.urls
