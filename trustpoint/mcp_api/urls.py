# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URLs for the MCP endpoint and OAuth discovery documents."""

from django.urls import path, re_path

from mcp_api.oauth import AuthorizationView, ClientRegistrationView
from mcp_api.views import (
    AuthorizationServerMetadataView,
    McpView,
    ProtectedResourceMetadataView,
)

app_name = 'mcp_api'

urlpatterns = [
    re_path(r'^mcp/?$', McpView.as_view(), name='endpoint'),
    path(
        '.well-known/oauth-authorization-server',
        AuthorizationServerMetadataView.as_view(),
        name='authorization-server-metadata',
    ),
    path(
        '.well-known/oauth-authorization-server/mcp',
        AuthorizationServerMetadataView.as_view(),
        name='authorization-server-metadata-mcp',
    ),
    path(
        '.well-known/oauth-protected-resource',
        ProtectedResourceMetadataView.as_view(),
        name='protected-resource-metadata',
    ),
    path(
        '.well-known/oauth-protected-resource/mcp',
        ProtectedResourceMetadataView.as_view(),
        name='protected-resource-metadata-mcp',
    ),
    path(
        '.well-known/oauth-registration',
        ClientRegistrationView.as_view(),
        name='oauth-registration',
    ),
    path('oauth/authorize', AuthorizationView.as_view(), name='oauth-authorize'),
]
