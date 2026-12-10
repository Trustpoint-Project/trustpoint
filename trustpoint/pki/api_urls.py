# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""URL configuration for Certificate API endpoints.

Defines routes that map API requests to their corresponding viewsets and views.
"""

from rest_framework.routers import DefaultRouter

from pki.views.ca_api import CaRolloverViewSet, CaViewSet, CrlViewSet, IssuingCaManagementViewSet
from pki.views.cert_profiles import CertProfileViewSet
from pki.views.certificates import CertificateViewSet
from pki.views.credential_api import IssuedCredentialViewSet
from pki.views.domains import DevIdRegistrationViewSet, DomainViewSet
from pki.views.owner_credentials_api import DevOwnerIdViewSet
from pki.views.truststores import TruststoreViewSet

router = DefaultRouter()
router.register(r'certificates', CertificateViewSet, basename='certificate')
router.register(r'credentials', IssuedCredentialViewSet, basename='credential')
router.register(r'cert-profiles', CertProfileViewSet, basename='cert-profiles')
router.register(r'issuing-cas', IssuingCaManagementViewSet, basename='issuing-ca')
router.register(r'cas', CaViewSet, basename='ca')
router.register(r'crls', CrlViewSet, basename='crl-api')
router.register(r'ca-rollovers', CaRolloverViewSet, basename='ca-rollover')
router.register(r'truststores', TruststoreViewSet, basename='truststore')
router.register(r'domains', DomainViewSet, basename='domain')
router.register(r'devid-registrations', DevIdRegistrationViewSet, basename='devid-registration')
router.register(r'devownerid', DevOwnerIdViewSet, basename='devownerid')

urlpatterns = router.urls
