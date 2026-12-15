# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""API URL configuration for the agents application."""

from django.urls import path
from rest_framework.routers import DefaultRouter

from agents.api_views import AgentJobResultView, AgentJobsView, TrustpointAgentViewSet

app_name = 'agents_api'

router = DefaultRouter()
router.register(r'agents', TrustpointAgentViewSet, basename='agent')

urlpatterns = [
    # The agent-authenticated paths must precede the router so 'jobs' is not parsed as an agent id.
    path('agents/jobs/', AgentJobsView.as_view(), name='agent-jobs'),
    path('agents/jobs/result/', AgentJobResultView.as_view(), name='agent-jobs-result'),
    *router.urls,
]
