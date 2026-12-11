# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for the devices application."""

from .agents import (
    AgentCreateOneToOneOnboardingView,
    AgentTableView,
)
from .browser_onboarding import (
    DeviceBrowserOnboardingCancelView,
    DeviceBrowserOnboardingOTPView,
    DeviceOnboardingBrowserLoginView,
)
from .clm import (
    DeviceCertificateLifecycleManagementSummaryView,
    OpcUaGdsPushCertificateLifecycleManagementSummaryView,
)
from .credential_issuance import (
    DeviceChooseDomainCredentialIssuanceMethodView,
    DeviceChooseIssuanceMethodView,
    DeviceIssueCsrCredentialView,
    DeviceIssueDomainCredentialCsrView,
    DeviceIssueDomainCredentialView,
    DeviceIssueProfileCredentialView,
    DeviceNoOnboardingIssueNewApplicationCredentialView,
    DeviceOnboardingIssueNewApplicationCredentialView,
    DeviceSelectCertificateProfileNewApplicationCredentialView,
    OpcUaGdsPushDiscoveredCertificateView,
    OpcUaGdsPushDiscoverServerView,
    OpcUaGdsPushIssueDomainCredentialView,
    OpcUaGdsPushOnboardingIssueNewApplicationCredentialView,
    OpcUaGdsPushTruststoreAssociationView,
)
from .delete import (
    AgentsBulkDeleteView,
    DeviceBulkDeleteView,
    OpcUaGdsPushBulkDeleteView,
)
from .device_api import DeviceViewSet
from .device_create import (
    DeviceCreateAddOnboardingTypeView,
    DeviceCreateChooseOnboardingView,
    DeviceCreateNoOnboardingView,
    DeviceCreateOnboardingView,
    DeviceCreateOpcUaGdsPushView,
    NamedCurveMissingForEccErrorMsg,
    OpcUaGdsPushCreateChooseOnboardingView,
    OpcUaGdsPushCreateOnboardingView,
    PublicKeyInfoMissingErrorMsg,
)
from .device_secrets import DeviceSecretChangeView
from .download import (
    DeviceBrowserCredentialDownloadView,
    DeviceCertificateDownloadView,
    DeviceDownloadPageDispatcherView,
    DeviceManualCredentialDownloadView,
)
from .gds_push import (
    OpcUaGdsPushApplicationCredentialMappingsView,
    OpcUaGdsPushCertRenewalSettingsView,
    OpcUaGdsPushDomainCredentialRenewalSettingsView,
    OpcUaGdsPushMappedCredentialsUpdateView,
    OpcUaGdsPushRefreshInventoryView,
    OpcUaGdsPushTrustlistAuthoritativePreviewView,
    OpcUaGdsPushTrustlistModeView,
    OpcUaGdsPushUpdateServerCertificateConfirmView,
    OpcUaGdsPushUpdateServerCertificateView,
    OpcUaGdsPushUpdateTrustlistView,
    TrustBundleDownloadView,
)
from .revoke import (
    DeviceBulkRevokeView,
    DeviceIssuedCredentialRevocationView,
    OpcUaGdsPushBulkRevokeView,
    OpcUaGdsPushIssuedCredentialRevocationView,
)
from .tables import (
    DeviceTableView,
)

__all__ = [
    'AgentCreateOneToOneOnboardingView',
    'AgentTableView',
    'AgentsBulkDeleteView',
    'DeviceBrowserCredentialDownloadView',
    'DeviceBrowserOnboardingCancelView',
    'DeviceBrowserOnboardingOTPView',
    'DeviceBulkDeleteView',
    'DeviceBulkRevokeView',
    'DeviceCertificateDownloadView',
    'DeviceCertificateLifecycleManagementSummaryView',
    'DeviceChooseDomainCredentialIssuanceMethodView',
    'DeviceChooseIssuanceMethodView',
    'DeviceCreateAddOnboardingTypeView',
    'DeviceCreateChooseOnboardingView',
    'DeviceCreateNoOnboardingView',
    'DeviceCreateOnboardingView',
    'DeviceCreateOpcUaGdsPushView',
    'DeviceDownloadPageDispatcherView',
    'DeviceIssueCsrCredentialView',
    'DeviceIssueDomainCredentialCsrView',
    'DeviceIssueDomainCredentialView',
    'DeviceIssueProfileCredentialView',
    'DeviceIssuedCredentialRevocationView',
    'DeviceManualCredentialDownloadView',
    'DeviceNoOnboardingIssueNewApplicationCredentialView',
    'DeviceOnboardingBrowserLoginView',
    'DeviceOnboardingIssueNewApplicationCredentialView',
    'DeviceSecretChangeView',
    'DeviceSelectCertificateProfileNewApplicationCredentialView',
    'DeviceTableView',
    'DeviceViewSet',
    'NamedCurveMissingForEccErrorMsg',
    'OpcUaGdsPushApplicationCredentialMappingsView',
    'OpcUaGdsPushBulkDeleteView',
    'OpcUaGdsPushBulkRevokeView',
    'OpcUaGdsPushCertRenewalSettingsView',
    'OpcUaGdsPushCertificateLifecycleManagementSummaryView',
    'OpcUaGdsPushCreateChooseOnboardingView',
    'OpcUaGdsPushCreateOnboardingView',
    'OpcUaGdsPushDiscoverServerView',
    'OpcUaGdsPushDiscoveredCertificateView',
    'OpcUaGdsPushDomainCredentialRenewalSettingsView',
    'OpcUaGdsPushIssueDomainCredentialView',
    'OpcUaGdsPushIssuedCredentialRevocationView',
    'OpcUaGdsPushMappedCredentialsUpdateView',
    'OpcUaGdsPushOnboardingIssueNewApplicationCredentialView',
    'OpcUaGdsPushRefreshInventoryView',
    'OpcUaGdsPushTrustlistAuthoritativePreviewView',
    'OpcUaGdsPushTrustlistModeView',
    'OpcUaGdsPushTruststoreAssociationView',
    'OpcUaGdsPushUpdateServerCertificateConfirmView',
    'OpcUaGdsPushUpdateServerCertificateView',
    'OpcUaGdsPushUpdateTrustlistView',
    'PublicKeyInfoMissingErrorMsg',
    'TrustBundleDownloadView',
]
