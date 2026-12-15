# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for reusable issuing-CA certificate-request view mixins."""

from __future__ import annotations

from http import HTTPStatus
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from django.core.exceptions import ValidationError
from django.test import RequestFactory

from pki.models import CertificateProfileModel, CredentialModel
from pki.services.ca_enrollment import finalize_est_issuing_ca
from pki.util.certificate_request import build_cert_content_summary
from pki.views.issuing_cas import (
    IssuingCaDefineCertContentEstView,
    IssuingCaExternalCsrView,
    IssuingCaRequestCertCmpView,
    IssuingCaRequestCertEstView,
)


def test_certificate_content_summary_formats_subject_sans_and_validity() -> None:
    """Content summaries label all supplied subject, SAN, and validity fields."""
    summary = build_cert_content_summary(
        {
            'common_name': 'ca.example',
            'organization_name': 'Trustpoint',
            'dns_names': ['ca.example'],
            'uris': ['urn:ca'],
            'days': 10,
            'minutes': 5,
        },
    )

    assert summary['subject'] == {'Common Name (CN)': 'ca.example', 'Organization (O)': 'Trustpoint'}
    assert summary['san'] == {'DNS Names': ['ca.example'], 'URIs': ['urn:ca']}
    assert summary['validity'] == '10 days, 5 minutes'
    assert build_cert_content_summary({})['validity'] == 'Not specified'


def test_est_and_cmp_request_data_convert_form_values() -> None:
    """EST and CMP request views produce the same nested request contract."""
    content = {
        'common_name': 'ca.example',
        'country_name': 'DE',
        'dns_names': ['ca.example'],
        'ip_addresses': '192.0.2.1',
        'days': '30',
    }
    est_view = IssuingCaRequestCertEstView()
    cmp_view = IssuingCaRequestCertCmpView()
    est = est_view.build_request_data_for_enrollment(content)
    cmp = cmp_view.build_request_data_for_enrollment(content)

    assert est == cmp
    assert IssuingCaExternalCsrView()._build_request_data_from_form(content) == est
    assert est['subj'] == {'common_name': 'ca.example', 'country_name': 'DE'}
    assert est['ext']['subject_alternative_name'] == {
        'dns_names': ['ca.example'],
        'ip_addresses': ['192.0.2.1'],
    }
    assert est['validity'] == {'days': 30}


@pytest.mark.django_db
def test_define_content_profile_selection_prefers_requested_then_issuing_default() -> None:
    """Certificate-content views resolve an explicit profile, then issuing_ca, then first."""
    selected = CertificateProfileModel.objects.create(
        unique_name='selected', display_name='Selected', profile_json={'type': 'cert_profile'}
    )
    default = CertificateProfileModel.objects.create(
        unique_name='issuing_ca', display_name='Default', profile_json={'type': 'cert_profile'}
    )
    view = IssuingCaDefineCertContentEstView()
    requested = RequestFactory().get('/', {'cert_profile_pk': selected.pk})

    assert view._resolve_cert_profile(requested) == selected
    assert view._resolve_cert_profile(RequestFactory().get('/')) == default

    default.delete()
    assert view._resolve_cert_profile(RequestFactory().get('/')) == selected


@pytest.mark.django_db
def test_request_cert_views_redirect_when_content_is_missing() -> None:
    """Certificate requests require certificate content in the session first."""
    ca = SimpleNamespace(pk=7, unique_name='remote-ca')
    view = IssuingCaRequestCertCmpView()
    view.state = {}
    view.edit_url_name = 'pki:issuing_cas-define-cert-content-cmp'
    request = RequestFactory().post('/')
    request.user = Mock(has_perm=Mock(return_value=True))
    request.session = {}
    view.get_object = Mock(return_value=ca)
    with patch(
        'pki.views.est_request.redirect', return_value=SimpleNamespace(status_code=HTTPStatus.FOUND)
    ) as redirect:
        response = view.post(request)

    assert response.status_code == HTTPStatus.FOUND
    redirect.assert_called_once_with('pki:issuing_cas-define-cert-content-cmp', pk=7)


def test_est_request_redirects_on_django_validation_error() -> None:
    credential = SimpleNamespace(pk=7)
    view = IssuingCaRequestCertEstView()
    view.state = {'content': {'common_name': 'remote-ca'}, 'profile_pk': 1, 'truststore_pk': 1}
    view.session_key = 'enrollment-state'
    request = RequestFactory().post('/')
    request.session = {view.session_key: view.state}
    view.get_object = Mock(return_value=credential)
    view.build_enrollment_context = Mock()
    view.enroll = Mock(return_value=(object(), []))
    view.finalize = Mock(side_effect=ValidationError('The certificate is missing CA extensions.'))

    with (
        patch('pki.views.est_request.get_object_or_404'),
        patch('pki.views.est_request.messages.error') as error_message,
    ):
        response = view.post(request)

    assert response.status_code == HTTPStatus.FOUND
    assert view.session_key in request.session
    assert 'missing CA extensions' in error_message.call_args.args[1]


@pytest.mark.django_db
def test_est_ca_attachment_rolls_back_if_later_configuration_fails(issuing_ca_instance) -> None:
    existing = issuing_ca_instance['issuing_ca'].credential
    pending = CredentialModel.objects.create(
        credential_type=CredentialModel.CredentialTypeChoice.ISSUING_CA,
        managed_private_key=existing.managed_private_key,
    )

    def attach(credential, *_args):
        CredentialModel.objects.filter(pk=credential.pk).update(certificate=existing.certificate)

    with (
        patch('pki.services.ca_enrollment._attach_est_ca_certificate', side_effect=attach),
        patch(
            'pki.services.ca_enrollment.NoOnboardingConfigModel.objects.create',
            side_effect=ValidationError('Configuration rejected.'),
        ),
        pytest.raises(ValidationError, match='Configuration rejected'),
    ):
        finalize_est_issuing_ca(
            credential=pending,
            issued_cert=issuing_ca_instance['cert'],
            extra_certs=[],
            truststore=Mock(),
            cert_profile=Mock(),
            unique_name='est-rollback',
            remote_host='ca.example',
            remote_port=443,
            remote_path='',
            est_username='test',
            est_password='test',
        )

    pending.refresh_from_db()
    assert pending.certificate_id is None
