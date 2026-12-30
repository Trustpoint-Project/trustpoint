# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the devices urls."""

import pytest
from django.urls import resolve, reverse

from devices import views
from devices.views import owner_credentials as ztc_views
from help_pages import devices_help_views


@pytest.mark.parametrize(
    ('url_name', 'kwargs', 'view_class'),
    [
        # Main Pages
        ('devices:devices', {}, views.DeviceTableView),
        ('devices:agents', {}, views.AgentTableView),
        # Agent Create Views
        ('devices:agents_create_one_to_one', {}, views.AgentCreateOneToOneOnboardingView),
        # Create Views
        ('devices:devices_create', {}, views.DeviceCreateChooseOnboardingView),
        ('devices:devices_new_onboarding', {}, views.DeviceCreateAddOnboardingTypeView),
        ('devices:opc_ua_gds_push_create_redirect', {}, views.OpcUaGdsPushCreateChooseOnboardingView),
        ('devices:devices_create_no_onboarding', {}, views.DeviceCreateNoOnboardingView),
        ('devices:devices_create_onboarding', {}, views.DeviceCreateOnboardingView),
        ('devices:devices_create_opc_ua_gds_push', {}, views.DeviceCreateOpcUaGdsPushView),
        ('devices:opc_ua_gds_push_create_onboarding_redirect', {}, views.OpcUaGdsPushCreateOnboardingView),
        # Certificate Lifecycle Management
        ('devices:devices_change_secret', {'pk': 1}, views.DeviceSecretChangeView),
        (
            'devices:devices_certificate_lifecycle_management',
            {'pk': 1},
            views.DeviceCertificateLifecycleManagementSummaryView,
        ),
        (
            'devices:opc_ua_gds_push_certificate_lifecycle_management',
            {'pk': 1},
            views.OpcUaGdsPushCertificateLifecycleManagementSummaryView,
        ),
        # Certificate Lifecycle Management - No Onboarding Credential Issuance & Help Pages
        (
            'devices:devices_no_onboarding_clm_issue_application_credential',
            {'pk': 1},
            views.DeviceNoOnboardingIssueNewApplicationCredentialView,
        ),
        (
            'devices:devices_no_onboarding_cmp_shared_secret_help',
            {'pk': 1},
            devices_help_views.DeviceNoOnboardingCmpSharedSecretHelpView,
        ),
        (
            'devices:devices_no_onboarding_cmp_webui_help',
            {'pk': 1},
            devices_help_views.DeviceNoOnboardingCmpWebUiHelpView,
        ),
        (
            'devices:devices_no_onboarding_est_webui_help',
            {'pk': 1},
            devices_help_views.DeviceNoOnboardingEstWebUiHelpView,
        ),
        (
            'devices:devices_device_revoke_cmp_help',
            {'pk': 1},
            devices_help_views.DeviceCmpRevokeHelpView,
        ),
        (
            'devices:devices_no_onboarding_est_username_password_help',
            {'pk': 1},
            devices_help_views.DeviceNoOnboardingEstUsernamePasswordHelpView,
        ),
        (
            'devices:devices_no_onboarding_scep_help',
            {'pk': 1},
            devices_help_views.DeviceNoOnboardingScepHelpView,
        ),
        (
            'devices:devices_no_onboarding_rest_username_password_help',
            {'pk': 1},
            devices_help_views.DeviceNoOnboardingRestUsernamePasswordHelpView,
        ),
        (
            'devices:devices_no_onboarding_select_certificate_profile',
            {'pk': 1},
            views.DeviceSelectCertificateProfileNewApplicationCredentialView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_issue_profile_credential',
            {'pk': 1, 'profile_id': 1},
            views.DeviceIssueProfileCredentialView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_choose_issuance_method',
            {'pk': 1, 'profile_id': 1},
            views.DeviceChooseIssuanceMethodView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_issue_csr_credential',
            {'pk': 1, 'profile_id': 1},
            views.DeviceIssueCsrCredentialView,
        ),
        # Certificate Lifecycle Management - Onboarding Domain Credential Issuance & Help Pages
        (
            'devices:devices_certificate_lifecycle_management_issue_domain_credential_cmp_shared_secret',
            {'pk': 1},
            devices_help_views.DeviceOnboardingDomainCredentialCmpSharedSecretHelpView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_issue_domain_credential_est_username_password',
            {'pk': 1},
            devices_help_views.DeviceOnboardingDomainCredentialEstUsernamePasswordHelpView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_issue_domain_credential_rest_username_password',
            {'pk': 1},
            devices_help_views.DeviceOnboardingDomainCredentialRestUsernamePasswordHelpView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_choose_domain_credential_issuance_method',
            {'pk': 1, 'profile_id': 1},
            views.DeviceChooseDomainCredentialIssuanceMethodView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_issue_domain_credential',
            {'pk': 1, 'profile_id': 1},
            views.DeviceIssueDomainCredentialView,
        ),
        (
            'devices:devices_certificate_lifecycle_management_issue_domain_credential_csr',
            {'pk': 1, 'profile_id': 1},
            views.DeviceIssueDomainCredentialCsrView,
        ),
        # Agent Setup Profile Help & Downloads
        (
            'devices:devices_agent_setup_profile_help',
            {'pk': 1},
            devices_help_views.AgentDomainCredentialHelpView,
        ),
        (
            'devices:devices_agent_setup_profile_download',
            {'pk': 1},
            devices_help_views.AgentSetupProfileDownloadView,
        ),
        (
            'devices:devices_agent_setup_script_download',
            {'pk': 1},
            devices_help_views.AgentSetupScriptDownloadView,
        ),
        # Onboarding Application & OPC UA GDS Push Views
        # Duplicate route names resolve to the later-registered opc-ua-gds-push pattern.
        (
            'devices:devices_onboarding_clm_issue_application_credential',
            {'pk': 1},
            views.OpcUaGdsPushOnboardingIssueNewApplicationCredentialView,
        ),
        (
            'devices:devices_onboarding_clm_issue_domain_credential',
            {'pk': 1},
            views.OpcUaGdsPushIssueDomainCredentialView,
        ),
        ('devices:devices_discover_server', {'pk': 1}, views.OpcUaGdsPushDiscoverServerView),
        (
            'devices:devices_discovered_server_certificate',
            {'pk': 1},
            views.OpcUaGdsPushDiscoveredCertificateView,
        ),
        (
            'devices:devices_truststore_association',
            {'pk': 1},
            views.OpcUaGdsPushTruststoreAssociationView,
        ),
        (
            'devices:devices_onboarding_truststore_associated_help',
            {'pk': 1},
            devices_help_views.OpcUaGdsPushOnboardingHelpView,
        ),
        ('devices:trust_bundle_download', {'pk': 1}, views.TrustBundleDownloadView),
        (
            'devices:devices_onboarding_clm_issue_application_credential_cmp_domain_credential',
            {'pk': 1},
            devices_help_views.DeviceApplicationCertificateWithCmpDomainCredentialHelpView,
        ),
        (
            'devices:devices_onboarding_clm_issue_application_credential_opc_ua_gds_push_domain_credential',
            {'pk': 1},
            devices_help_views.OpcUaGdsPushApplicationCertificateHelpView,
        ),
        (
            'devices:devices_onboarding_clm_issue_application_credential_est_domain_credential',
            {'pk': 1},
            devices_help_views.DeviceApplicationCertificateWithEstDomainCredentialHelpView,
        ),
        (
            'devices:devices_onboarding_clm_issue_application_credential_rest_domain_credential',
            {'pk': 1},
            devices_help_views.DeviceApplicationCertificateWithRestDomainCredentialHelpView,
        ),
        # Downloads & Browser Onboarding
        ('devices:devices_download', {'pk': 1}, views.DeviceDownloadPageDispatcherView),
        ('devices:devices_opc_ua_gds_push_download', {'pk': 1}, views.DeviceDownloadPageDispatcherView),
        ('devices:devices_credential-download', {'pk': 1}, views.DeviceManualCredentialDownloadView),
        (
            'devices:devices_opc_ua_gds_push_credential-download',
            {'pk': 1},
            views.DeviceManualCredentialDownloadView,
        ),
        ('devices:devices_browser_otp_view', {'pk': 1}, views.DeviceBrowserOnboardingOTPView),
        ('devices:devices_certificate-download', {'pk': 1}, views.DeviceCertificateDownloadView),
        (
            'devices:devices_opc_ua_gds_push_certificate-download',
            {'pk': 1},
            views.DeviceCertificateDownloadView,
        ),
        ('devices:devices_browser_cancel', {'pk': 1}, views.DeviceBrowserOnboardingCancelView),
        ('devices:browser_login', {}, views.DeviceOnboardingBrowserLoginView),
        ('devices:browser_domain_credential_download', {'pk': 1}, views.DeviceBrowserCredentialDownloadView),
        # OPC UA GDS Push Actions
        ('devices:devices_update_trustlist', {'pk': 1}, views.OpcUaGdsPushUpdateTrustlistView),
        ('devices:devices_update_server_certificate', {'pk': 1}, views.OpcUaGdsPushUpdateServerCertificateView),
        (
            'devices:devices_update_server_certificate_confirm',
            {'pk': 1},
            views.OpcUaGdsPushUpdateServerCertificateConfirmView,
        ),
        (
            'devices:devices_gds_push_certificate_mappings',
            {'pk': 1},
            views.OpcUaGdsPushApplicationCredentialMappingsView,
        ),
        (
            'devices:devices_gds_push_update_mapped_credentials',
            {'pk': 1},
            views.OpcUaGdsPushMappedCredentialsUpdateView,
        ),
        ('devices:devices_refresh_inventory', {'pk': 1}, views.OpcUaGdsPushRefreshInventoryView),
        ('devices:devices_trustlist_mode', {'pk': 1}, views.OpcUaGdsPushTrustlistModeView),
        (
            'devices:devices_trustlist_authoritative_preview',
            {'pk': 1},
            views.OpcUaGdsPushTrustlistAuthoritativePreviewView,
        ),
        (
            'devices:devices_domain_credential_renewal_settings',
            {'pk': 1},
            views.OpcUaGdsPushDomainCredentialRenewalSettingsView,
        ),
        ('devices:devices_cert_renewal_settings', {'pk': 1}, views.OpcUaGdsPushCertRenewalSettingsView),
        # Revocation & Deletion
        # Duplicate route name resolves to the later-registered opc-ua-gds-push pattern.
        (
            'devices:devices_credential_revoke',
            {'pk': 1},
            views.OpcUaGdsPushIssuedCredentialRevocationView,
        ),
        ('devices:devices_device_revoke', {'pks': '1/2/3'}, views.DeviceBulkRevokeView),
        ('devices:opc_ua_gds_push_device_revoke', {'pks': '1/2/3'}, views.DeviceBulkRevokeView),
        ('devices:agents_device_revoke', {'pks': '1/2/3'}, views.DeviceBulkRevokeView),
        ('devices:devices_device_delete', {'pks': '1/2/3'}, views.DeviceBulkDeleteView),
        ('devices:agents_device_delete', {'pks': '1/2/3'}, views.AgentsBulkDeleteView),
        # Zero-Touch Credentials (Owner Credentials) & AOKI Help
        ('devices:zero_touch_credentials', {}, ztc_views.OwnerCredentialTableView),
        ('devices:zero_touch_credentials-details', {'pk': 1}, ztc_views.OwnerCredentialDetailView),
        ('devices:zero_touch_credentials-add', {}, ztc_views.OwnerCredentialAddMethodSelectView),
        ('devices:zero_touch_credentials-add-file_import', {}, ztc_views.OwnerCredentialFileImportView),
        (
            'devices:zero_touch_credentials-add-file_import-pkcs12',
            {},
            ztc_views.OwnerCredentialPkcs12ImportView,
        ),
        (
            'devices:zero_touch_credentials-external-csr-key',
            {},
            ztc_views.OwnerCredentialExternalCsrKeyView,
        ),
        (
            'devices:zero_touch_credentials-external-csr-content',
            {'pk': 1},
            ztc_views.OwnerCredentialExternalCsrContentView,
        ),
        ('devices:zero_touch_credentials-external-csr', {'pk': 1}, ztc_views.OwnerCredentialExternalCsrView),
        (
            'devices:zero_touch_credentials-add-management-ca',
            {},
            ztc_views.OwnerCredentialAddManagementCaView,
        ),
        (
            'devices:zero_touch_credentials-onboarding-setup',
            {'pk': 1},
            ztc_views.OwnerCredentialOnboardingSetupView,
        ),
        ('devices:zero_touch_credentials-clm', {'pk': 1}, ztc_views.OwnerCredentialCLMView),
        (
            'devices:zero_touch_credentials-define-cert-content-management-ca',
            {'pk': 1},
            ztc_views.OwnerCredentialDefineCertContentManagementCaView,
        ),
        (
            'devices:zero_touch_credentials-request-cert-management-ca',
            {'pk': 1},
            ztc_views.OwnerCredentialRequestCertManagementCaView,
        ),
        ('devices:zero_touch_credentials-delete', {'pk': 1}, ztc_views.IssuedCredentialDeleteView),
        (
            'devices:zero_touch_credentials-delete_confirm',
            {'pks': '1/2/3'},
            ztc_views.OwnerCredentialBulkDeleteConfirmView,
        ),
        ('devices:zero_touch_credentials-aoki_cmp_help', {}, devices_help_views.AokiCmpHelpView),
        ('devices:zero_touch_credentials-aoki_est_help', {}, devices_help_views.AokiEstHelpView),
        ('devices:zero_touch_credentials-aoki_setup_demo_env', {}, devices_help_views.AokiSetupDemoEnvView),
        (
            'devices:zero_touch_credentials-aoki_demo_download',
            {'filename': 'demo.tar.gz'},
            devices_help_views.AokiDemoDownloadView,
        ),
        ('devices:scep_config_download', {'pk': 1}, devices_help_views.DownloadScepConfigView),
    ],
)
def test_url_resolves(url_name: str, kwargs: dict[str, str | int], view_class: type) -> None:
    """Test that each named URL reverses and resolves to the expected view."""
    url = reverse(url_name, kwargs=kwargs)
    resolver = resolve(url)

    assert resolver.view_name == url_name
    assert resolver.func.view_class == view_class, f'Failed on {url_name}'  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ('path', 'view_name', 'view_class'),
    [
        # Shadowed standard-device routes sharing a URL name with later opc-ua-gds-push routes.
        (
            '/devices/certificate-lifecycle-management/1/onboarding/issue-application-credential/',
            'devices:devices_onboarding_clm_issue_application_credential',
            views.DeviceOnboardingIssueNewApplicationCredentialView,
        ),
        (
            '/devices/certificate-lifecycle-management/1/onboarding/issue-application-credential/est-domain-credential/',
            'devices:devices_onboarding_clm_issue_application_credential_est_domain_credential',
            devices_help_views.DeviceApplicationCertificateWithEstDomainCredentialHelpView,
        ),
        (
            '/devices/revoke/1/',
            'devices:devices_credential_revoke',
            views.DeviceIssuedCredentialRevocationView,
        ),
        (
            '/devices/delete-device/1/2/3/',
            'devices:devices_device_delete',
            views.DeviceBulkDeleteView,
        ),
        # Optional pks variants without trailing IDs.
        ('/devices/revoke-device/', 'devices:devices_device_revoke', views.DeviceBulkRevokeView),
        (
            '/devices/opc-ua-gds-push/revoke-device/',
            'devices:opc_ua_gds_push_device_revoke',
            views.DeviceBulkRevokeView,
        ),
        (
            '/devices/agents/revoke-device/',
            'devices:agents_device_revoke',
            views.DeviceBulkRevokeView,
        ),
        ('/devices/delete-device/', 'devices:devices_device_delete', views.DeviceBulkDeleteView),
        (
            '/devices/opc-ua-gds-push/delete-device/',
            'devices:devices_device_delete',
            views.DeviceBulkDeleteView,
        ),
        ('/devices/agents/delete-device/', 'devices:agents_device_delete', views.AgentsBulkDeleteView),
        (
            '/devices/zero-touch-credentials/delete/',
            'devices:zero_touch_credentials-delete_confirm',
            ztc_views.OwnerCredentialBulkDeleteConfirmView,
        ),
    ],
)
def test_direct_path_resolves(path: str, view_name: str, view_class: type) -> None:
    """Test shadowed routes and optional-parameter paths resolve directly."""
    resolver = resolve(path)

    assert resolver.view_name == view_name
    assert resolver.func.view_class == view_class, f'Failed on {path}'  # type: ignore[attr-defined]
