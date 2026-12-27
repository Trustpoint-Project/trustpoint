# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URL configuration for trustpoint project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.0/topics/http/urls/

Examples:
---------
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))

"""

from django.conf import settings
from django.contrib import admin
from django.http import FileResponse, Http404, HttpRequest, HttpResponse
from django.urls import include, path, re_path
from django.utils import timezone
from django.views.decorators.csp import csp_override
from django.views.decorators.http import last_modified
from django.views.decorators.vary import vary_on_cookie
from django.views.i18n import JavaScriptCatalog
from django.views.static import serve
from drf_spectacular.utils import extend_schema, extend_schema_view
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularRedocView,
    SpectacularSwaggerView,
)
from rest_framework_simplejwt.views import (
    TokenRefreshView,
)

from pki.views.issuing_cas import CrlDownloadView
from users.oauth2_views import RestTokenRefreshSerializer, ServiceAccountTokenObtainPairView

from .views import base, margo
from .views.prometheus import prometheus_metrics_view

last_modified_date = timezone.now()


@extend_schema_view(
    post=extend_schema(
        tags=['auth'],
        summary='Refresh JWT access token',
        description='Obtain a new access token using a valid refresh token.',
    )
)
class CustomTokenRefreshView(TokenRefreshView):
    """Refresh JWT token endpoint."""

    serializer_class = RestTokenRefreshSerializer


def _debug_media(request: HttpRequest, path: str) -> HttpResponse | FileResponse:
    """Serve debug media except private backup artifacts."""
    if path == 'backups' or path.startswith('backups/'):
        msg = 'Backup files are not served as public media.'
        raise Http404(msg)
    return serve(request, path, document_root=str(settings.MEDIA_ROOT))


if settings.DEBUG:
    media_prefix = settings.MEDIA_URL.strip('/')
    urlpatterns = [
        path('admin/', admin.site.urls),
        re_path(rf'^{media_prefix}/(?P<path>.*)$', _debug_media),
    ]
else:
    urlpatterns = []

urlpatterns += [
    path('', include('mcp_api.urls')),
    path('users/', include('users.urls')),
    path('signer/', include('signer.urls')),
    path('pki/', include('pki.urls')),
    path('crl/<int:pk>/', CrlDownloadView.as_view(), name='crl-download'),
    path('crl/<int:pk>.crl', CrlDownloadView.as_view(), name='crl-download-file'),
    path('.well-known/cmp/', include('cmp.urls')),
    path('.well-known/est/', include('est.urls')),
    path('.well-known/spiffe/<str:slug>/bundle.json', margo.bundle, {'spiffe': True}, name='spiffe-bundle'),
    path('.well-known/margo', margo.discovery, name='margo-discovery-default'),
    path('.well-known/margo/<str:slug>', margo.discovery, name='margo-discovery'),
    path('.well-known/margo/<str:slug>/bundle.json', margo.bundle, name='margo-bundle'),
    path('.well-known/scep/', include('scep.urls')),
    path('rest/', include('rest_pki.urls')),
    path('aoki/', include('aoki.urls')),
    path('home/', include('home.urls')),
    path('devices/', include('devices.urls')),
    path('management/', include('management.urls')),
    path('prometheus/metrics', prometheus_metrics_view, name='prometheus-metrics'),
    path('i18n/', include('django.conf.urls.i18n')),
    path(
        'jsi18n/',
        vary_on_cookie(last_modified(lambda _req, **_kw: last_modified_date)(JavaScriptCatalog.as_view())),
        name='javascript-catalog',
    ),
    path('', base.IndexView.as_view()),
    path('discovery/', include('discovery.urls')),
    path('workflows2/', include('workflows2.urls', namespace='workflows2')),
    # Web UI Routes
    path('agents/', include('agents.urls', namespace='agents')),
    # API URLs
    path('api/', include('devices.api_urls')),
    path('api/', include('pki.api_urls')),
    path('api/', include('signer.api_urls')),
    path('api/', include('management.api_urls')),
    path('api/', include('rest_pki.api_urls')),
    path('api/', include('agents.api_urls')),
    path('api/', include('workflows2.api_urls')),
    path('api/token/', ServiceAccountTokenObtainPairView.as_view(), name='token_obtain_pair'),
    path('api/token/refresh/', CustomTokenRefreshView.as_view(), name='token_refresh'),
    # Swagger & Redoc
    path('schema/', SpectacularAPIView.as_view(), name='schema'),
    path('swagger/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    path(
        'redoc/',
        csp_override(settings.REDOC_CSP)(SpectacularRedocView.as_view(url_name='schema')),
        name='redoc',
    ),
]
