# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URL configuration for the management application."""

from django.urls import path, re_path

from management.views import organization, traceability_signing

from .views import (
    IndexView,
    audit_log,
    backend_configuration,
    backup,
    docs,
    help_support,
    logging,
    notifications,
    role_management,
    service_accounts,
    settings,
    tls,
    tls_external_csr,
    tls_issuance,
    user_authentication,
    user_management,
)

app_name = 'management'
urlpatterns = [
    path('', IndexView.as_view(), name='index'),
    # Settings URLs
    path('settings/', settings.SettingsTabView.as_view(), name='settings'),
    path('settings/security/', settings.SecuritySettingsView.as_view(), name='settings-security'),
    path(
        'settings/account-security/',
        settings.AccountSecuritySettingsView.as_view(),
        name='settings-account-security',
    ),
    path('settings/logging/', settings.LoggingSettingsView.as_view(), name='settings-logging'),
    path('settings/notifications/', settings.NotificationSettingsView.as_view(), name='settings-notifications'),
    path('settings/metrics/', settings.MetricsSettingsView.as_view(), name='settings-metrics'),
    # Backward compatibility for log level change
    path('loglevel/change', settings.ChangeLogLevelView.as_view(), name='change-loglevel'),
    # Logging file views
    path('logging/files/', logging.LoggingFilesTableView.as_view(), name='logging-files'),
    re_path(
        r'^logging/files/details/(?P<filename>trustpoint\.log(?:\.\d{1,5})?)/?$',
        logging.LoggingFilesDetailsView.as_view(),
        name='logging-files-details',
    ),
    re_path(
        r'^logging/files/download/(?P<filename>trustpoint\.log(?:\.\d{1,5})?)/?$',
        logging.LoggingFilesDownloadView.as_view(),
        name='logging-files-download',
    ),
    re_path(
        r'^logging/files/download/(?P<archive_format>tar\.gz|zip)(?P<filenames>(?:/trustpoint\.log(\.\d{1,5})?)+)/?$',
        logging.LoggingFilesDownloadMultipleView.as_view(),
        name='logging-files-download-multiple',
    ),
    # TLS views
    path('tls/', tls.TlsView.as_view(), name='tls'),
    path('tls/add/external-csr/key/', tls_external_csr.TlsExternalCsrKeyView.as_view(), name='tls-external-csr-key'),
    path(
        'tls/add/external-csr/<int:pk>/truststore/',
        tls_external_csr.TlsExternalCsrTruststoreView.as_view(),
        name='tls-external-csr-truststore',
    ),
    path(
        'tls/add/external-csr/<int:pk>/content/',
        tls_external_csr.TlsExternalCsrContentView.as_view(),
        name='tls-external-csr-content',
    ),
    path('tls/add/external-csr/<int:pk>/', tls_external_csr.TlsExternalCsrView.as_view(), name='tls-external-csr'),
    path(
        'tls/add/external-csr/<int:pk>/cancel/',
        tls_external_csr.TlsExternalCsrCancelView.as_view(),
        name='tls-external-csr-cancel',
    ),
    # TLS issuance: external EST and local Issuing CA
    path('tls/add/request-est/', tls_issuance.TlsAddRequestEstView.as_view(), name='tls-request-est'),
    path(
        'tls/truststore-association/<int:pk>/',
        tls_issuance.TlsTruststoreAssociationView.as_view(),
        name='tls-truststore-association',
    ),
    path(
        'tls/define-cert-content-est/<int:pk>/',
        tls_issuance.TlsDefineCertContentEstView.as_view(),
        name='tls-define-cert-content-est',
    ),
    path(
        'tls/request-cert-est/<int:pk>/',
        tls_issuance.TlsRequestCertEstView.as_view(),
        name='tls-request-cert-est',
    ),
    path('tls/add/request-cmp/', tls_issuance.TlsAddRequestCmpView.as_view(), name='tls-request-cmp'),
    path(
        'tls/cmp-truststore-association/<int:pk>/',
        tls_issuance.TlsCmpTruststoreAssociationView.as_view(),
        name='tls-cmp-truststore-association',
    ),
    path(
        'tls/define-cert-content-cmp/<int:pk>/',
        tls_issuance.TlsDefineCertContentCmpView.as_view(),
        name='tls-define-cert-content-cmp',
    ),
    path(
        'tls/request-cert-cmp/<int:pk>/',
        tls_issuance.TlsRequestCertCmpView.as_view(),
        name='tls-request-cert-cmp',
    ),
    path('tls/add/local/key/', tls_issuance.TlsLocalCaKeyView.as_view(), name='tls-local-key'),
    path('tls/add/local/<int:pk>/content/', tls_issuance.TlsLocalCaContentView.as_view(), name='tls-local-content'),
    path('tls/add/local/<int:pk>/request/', tls_issuance.TlsLocalCaRequestView.as_view(), name='tls-local-request'),
    path(
        'tls/add/method-select/',
        tls.TlsAddMethodSelectView.as_view(),
        name='tls-add-method_select',
    ),
    path(
        'tls/add/generate-tls',
        tls.GenerateTlsCertificateView.as_view(),
        name='tls-generate',
    ),
    path(
        'tls/add/file-import/pkcs12',
        tls.TlsAddFileImportPkcs12View.as_view(),
        name='tls-add-file_import-pkcs12',
    ),
    path(
        'tls/add/file-import/separate-files',
        tls.TlsAddFileImportSeparateFilesView.as_view(),
        name='tls-add-file_import-separate_files',
    ),
    re_path(
        r'^tls/delete(?:/(?P<pks>([0-9]+/)*[0-9]*))?/?$',
        tls.TlsBulkDeleteConfirmView.as_view(),
        name='tls-delete_confirm',
    ),
    path('tls/activate/<int:pk>', tls.ActivateTlsServerView.as_view(), name='activate-tls'),
    # Backup views
    path(
        'backups/',
        backup.BackupManageView.as_view(extra_context={'page_category': 'management', 'page_name': 'backup'}),
        name='backups',
    ),
    path('backups/download/<str:filename>/', backup.BackupFileDownloadView.as_view(), name='backup-download'),
    path(
        'backups/download-multiple/<str:archive_format>/',
        backup.BackupFilesDownloadMultipleView.as_view(),
        name='backup-download-multiple',
    ),
    path('backups/delete-multiple/', backup.BackupFilesDeleteMultipleView.as_view(), name='backup-delete-multiple'),
    # Other views
    path('help/', help_support.HelpView.as_view(), name='help'),
    path('docs/build/trigger/', docs.BuildDocsTriggerView.as_view(), name='trigger_build_docs'),
    path('docs/', docs.ServeLocalDocsView.as_view(), name='local_docs'),
    path('docs/<path:path>', docs.ServeLocalDocsView.as_view(), name='local_docs_path'),
    path(
        'backend-configuration/',
        backend_configuration.BackendConfigurationView.as_view(),
        name='backend_configuration',
    ),
    path(
        'backend-configuration/pkcs11-assets/<str:asset>/download/',
        backend_configuration.BackendConfigurationPkcs11AssetDownloadView.as_view(),
        name='backend_configuration_pkcs11_asset_download',
    ),
    path('notifications/refresh/', notifications.RefreshNotificationsView.as_view(), name='refresh_notifications'),
    path('notifications/<int:pk>/delete/', notifications.NotificationDeleteView.as_view(), name='notification_delete'),
    path('user-management/', user_management.UserTableView.as_view(), name='user_management'),
    path('user-management/add_user/', user_management.UserCreateView.as_view(), name='add_user'),
    path('user-management/<int:pk>/delete/', user_management.UserDeleteView.as_view(), name='delete_user'),
    path('user-management/<int:pk>/configure/', user_management.UserConfigureView.as_view(), name='configure_user'),
    path('user-management/<int:pk>/details/', user_management.UserDetailsView.as_view(), name='user_details'),
    path('user-management/<int:pk>/change_role/', user_management.UserChangeRoleView.as_view(), name='change_role'),
    path(
        'user-management/<int:pk>/change_password/',
        user_management.UserChangePasswordView.as_view(),
        name='change_password',
    ),
    path(
        'user-management/<int:pk>/reset_otp/',
        user_management.UserResetOTPView.as_view(),
        name='reset_otp',
    ),
    path(
        'user-management/<int:pk>/enable/',
        user_management.UserEnableView.as_view(),
        name='enable_user',
    ),
    path(
        'user-management/<int:pk>/revoke-oidc-sessions/',
        user_management.UserRevokeOidcSessionsView.as_view(),
        name='revoke_oidc_sessions',
    ),
    path('user-authentication/', user_authentication.UserAuthenticationView.as_view(), name='user_authentication'),
    path(
        'user-authentication/certificate/',
        user_authentication.CertificateAuthenticationConfigureView.as_view(),
        name='certificate_authentication',
    ),
    path(
        'user-authentication/password/',
        user_authentication.PasswordPolicyConfigureView.as_view(),
        name='password_policy',
    ),
    path(
        'user-authentication/oidc/',
        user_authentication.OidcAuthenticationConfigureView.as_view(),
        name='oidc_authentication',
    ),
    path(
        'user-authentication/password/list/download/',
        user_authentication.PasswordPolicyListDownloadView.as_view(),
        name='password_policy_list_download',
    ),
    path('role_management/', role_management.RoleTableView.as_view(), name='role_management'),
    path('role_management/add/', role_management.RoleCreateView.as_view(), name='add_role'),
    path('role_management/<int:pk>/edit/', role_management.RoleEditView.as_view(), name='edit_role'),
    path('role_management/<int:pk>/delete/', role_management.RoleDeleteView.as_view(), name='delete_role'),
    path('notifications/', notifications.NotificationsListView.as_view(), name='notifications'),
    path('notifications/<int:pk>/', notifications.NotificationDetailsView.as_view(), name='notification_details'),
    path(
        'notifications/<int:pk>/mark-as-solved/',
        notifications.NotificationMarkSolvedView.as_view(),
        name='mark_as_solved',
    ),
    path(
        'notifications/<int:pk>/toggle-read/',
        notifications.NotificationToggleReadView.as_view(),
        name='notification_toggle_read',
    ),
    # Audit log
    path('audit-log/', audit_log.AuditLogListView.as_view(), name='audit-log'),
    path('audit-log/export/', audit_log.AuditLogExportView.as_view(), name='audit-log-export'),
    path(
        'audit-log/export/download/',
        audit_log.AuditLogExportDownloadView.as_view(),
        name='audit-log-export-download',
    ),
    path('audit-log/signing/', audit_log.AuditSigningConfigView.as_view(), name='audit-log-signing'),
    path(
        'audit-log/forwarding/',
        audit_log.AuditForwardingConfigView.as_view(),
        name='audit-log-forwarding',
    ),
    path('audit-log/verify/', audit_log.AuditLogVerifyView.as_view(), name='audit-log-verify'),
    # Organization
    path('organization/', organization.OrganizationTableView.as_view(), name='organization'),
    path('organization/add/', organization.OrganizationCreateView.as_view(), name='add_organization'),
    path('organization/<int:pk>/edit/', organization.OrganizationEditView.as_view(), name='edit_organization'),
    path('organization/<int:pk>/delete/', organization.OrganizationDeleteView.as_view(), name='delete_organization'),
    # Traceability Credentials
    path(
        'traceability-credentials/',
        traceability_signing.TraceabilityCredentialListView.as_view(),
        name='traceability_credentials',
    ),
    path(
        'traceability-credentials/create/',
        traceability_signing.TraceabilityCredentialCreateView.as_view(),
        name='traceability_credential_create',
    ),
    path(
        'traceability-credentials/create/<str:method>/',
        traceability_signing.TraceabilityCredentialConfigureView.as_view(),
        name='traceability_credential_configure',
    ),
    path(
        'traceability-credentials/<int:pk>/',
        traceability_signing.TraceabilityCredentialDetailView.as_view(),
        name='traceability_credential_detail',
    ),
    path(
        'traceability-credentials/<int:pk>/edit/',
        traceability_signing.TraceabilityCredentialEditView.as_view(),
        name='traceability_credential_edit',
    ),
    path(
        'traceability-credentials/<int:pk>/rotate/',
        traceability_signing.TraceabilityCredentialRotateView.as_view(),
        name='traceability_credential_rotate',
    ),
    path(
        'traceability-credentials/<int:pk>/retire/',
        traceability_signing.TraceabilityCredentialRetireView.as_view(),
        name='traceability_credential_retire',
    ),
    # Service Accounts
    path('service-accounts/', service_accounts.ServiceAccountListView.as_view(), name='service_account_list'),
    path(
        'service-accounts/create/', service_accounts.ServiceAccountCreateView.as_view(), name='service_account_create'
    ),
    path('service-accounts/created/', service_accounts.service_account_created_view, name='service_account_created'),
    path(
        'service-accounts/<int:pk>/', service_accounts.ServiceAccountDetailView.as_view(), name='service_account_detail'
    ),
    path(
        'service-accounts/<int:pk>/generate-credential/',
        service_accounts.generate_credential_view,
        name='generate_credential',
    ),
    path(
        'service-accounts/<int:pk>/delete/',
        service_accounts.ServiceAccountDeleteView.as_view(),
        name='delete_service_account',
    ),
    path(
        'service-accounts/credentials/<int:pk>/revoke/',
        service_accounts.revoke_credential_view,
        name='revoke_credential',
    ),
]
