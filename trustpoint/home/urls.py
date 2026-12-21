# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URL routes for the Home application, including Dashboard endpoints."""

from django.urls import path

from . import (
    analytics,
    simplified_view,
    topology,
    topology_certificates,
    topology_child,
    topology_creation,
    topology_panels,
    topology_renewal,
    topology_revocation,
    topology_workflows,
    views,
)

app_name = 'home'
urlpatterns = [
    path('', views.IndexView.as_view(), name='index'),
    path('topology/', topology.overview, name='overview'),
    path('topology/management/', topology.management, name='management'),
    path('topology/workflows/', topology.workflows, name='workflows'),
    path('topology/authorities/<slug:group>/', topology.authorities, name='authorities'),
    path('topology/ca/<int:pk>/', topology.authority, name='authority'),
    path('topology/domains/', topology.domains, name='domains'),
    path('topology/domains/<int:pk>/', topology.domain, name='domain'),
    path('topology/ca/<int:pk>/configuration/', topology_panels.AuthorityPanel.as_view(), name='configure_ca'),
    path('topology/domains/<int:pk>/configuration/', topology_panels.DomainPanel.as_view(), name='configure_domain'),
    path('topology/ca/<int:pk>/import-child/', topology_child.ImportChild.as_view(), name='import_child'),
    path('topology/ca/<int:pk>/add-domain/', topology_creation.CreateDomain.as_view(), name='create_domain'),
    path(
        'topology/domains/<int:pk>/add-device/<slug:method>/',
        topology_creation.CreateDevice.as_view(),
        name='create_device',
    ),
    path('topology/devices/', topology.devices, name='devices'),
    path('topology/devices/<int:pk>/', topology.device, name='device'),
    path('topology/workflows/new/', topology_workflows.create_workflow, name='new_workflow'),
    path('topology/revoke/', topology_revocation.revoke_scope, name='revoke_scope'),
    path(
        'topology/devices/<int:device_id>/credentials/<int:pk>/renew/',
        topology_renewal.renew_credential,
        name='renew_credential',
    ),
    path('topology/devices/<int:device_id>/issuances/<int:pk>/', topology_certificates.issuance, name='issuance'),
    path('topology/certificates/<int:pk>/', topology_certificates.CertificateTopology.as_view(), name='certificate'),
    path(
        'topology/credentials/<int:credential>/primary/<int:primary>/certificates/<int:pk>/',
        topology_certificates.CertificateTopology.as_view(),
        name='path_certificate',
    ),
    path('dashboard_data/', views.DashboardChartsAndCountsView.as_view(), name='dashboard_data'),
    path('dashboard/', views.DashboardView.as_view(), name='dashboard'),
    path('dashboard/overview/', views.DashboardOverviewAPIView.as_view(), name='dashboard_overview'),
    path(
        'dashboard/notifications/',
        views.DashboardNotificationsAPIView.as_view(),
        name='dashboard_notifications',
    ),
    path('dashboard/security/', views.DashboardSecurityAPIView.as_view(), name='dashboard_security'),
    path('dashboard/analytics/', analytics.DashboardAnalyticsAPIView.as_view(), name='dashboard_analytics'),
    path('simplified/', simplified_view.SimplifiedDomainOverviewView.as_view(), name='simplified_overview'),
    path(
        'simplified/enable-crl-cycle/<int:pk>/',
        simplified_view.EnableCrlCycleQuickActionView.as_view(),
        name='simplified_enable_crl_cycle',
    ),
]
