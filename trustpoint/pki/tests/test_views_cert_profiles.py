# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for certificate profile view behavior."""

from __future__ import annotations

import json
from http import HTTPStatus
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest
from django.http import HttpResponse
from django.test import RequestFactory
from django.urls import reverse

from devices.models import GdsPushCertificateMapping
from management.models.certificate_authentication import CertificateAuthenticationConfig
from pki.models import CertificateProfileModel
from pki.serializer.cert_profile import CertProfileDetailSerializer, CertProfileSerializer
from pki.views.cert_profiles import (
    CertProfileBulkDeleteConfirmView,
    CertProfileConfigView,
    CertProfileIssuanceView,
    CertProfileViewSet,
)


def profile_form(raw_json: object, unique_name: str = '') -> MagicMock:
    """Build a form mock exposing the fields read by profile configuration."""
    form = MagicMock()
    form.__getitem__.side_effect = lambda field: SimpleNamespace(
        value=lambda: raw_json if field == 'profile_json' else unique_name
    )
    return form


@pytest.mark.parametrize(
    ('raw_json', 'expected', 'state'),
    [
        (
            '',
            {
                'type': 'cert_profile',
                'credential_type': CertificateProfileModel.ProfileCredentialType.APPLICATION,
                'subj': {},
                'ext': {},
            },
            'valid',
        ),
        ('{"type": "cert_profile", "subj": {}}', {'type': 'cert_profile', 'subj': {}}, 'valid'),
        (
            '{"type": "cert_profile", "subj": {"common_name": "Müller"}}',
            {'type': 'cert_profile', 'subj': {'common_name': 'Müller'}},
            'valid',
        ),
        (
            '"{\\"type\\": \\"cert_profile\\", \\"subj\\": {}}"',
            {'type': 'cert_profile', 'subj': {}},
            'valid',
        ),
        ('{"a": "\\x"}', '{"a": "\\x"}', 'invalid'),
        ('not-json', 'not-json', 'invalid'),
    ],
)
def test_profile_config_context_parses_json_states(raw_json: str, expected: object, state: str) -> None:
    """Profile configuration exposes defaults, parsed JSON, and invalid text states."""
    view = CertProfileConfigView()
    view.request = RequestFactory().get('/profiles/config/')
    view.object = None
    with patch('pki.views.cert_profiles.UpdateView.get_context_data', return_value={'form': profile_form(raw_json)}):
        context = CertProfileConfigView.get_context_data(view)

    assert context['profile_json'] == expected
    assert context['json_valid'] is (state == 'valid')


def test_profile_config_initial_uses_existing_name() -> None:
    """Editing a profile seeds the form with its persistent name."""
    view = CertProfileConfigView()
    view.object = SimpleNamespace(unique_name='existing')
    with patch('pki.views.cert_profiles.UpdateView.get_initial', return_value={}) as initial:
        result = view.get_initial()

    initial.assert_called_once()
    assert result == {'unique_name': 'existing'}


@pytest.mark.parametrize('profile_json', ['{"type": "cert_profile"}', {'type': 'cert_profile'}])
def test_profile_issuance_form_kwargs_and_context_include_profile(profile_json: str | dict[str, str]) -> None:
    """Issuance views pass parsed profile content to the form and template."""
    view = CertProfileIssuanceView()
    view.profile = CertificateProfileModel(profile_json=profile_json)
    with patch('pki.views.cert_profiles.FormView.get_form_kwargs', return_value={'data': {}}):
        kwargs = view.get_form_kwargs()
    assert kwargs['profile'] == {'type': 'cert_profile'}

    with patch.object(view, 'get_form_kwargs', return_value={'profile': kwargs['profile']}):
        context = view.get_context_data()
    assert context['profile'] is view.profile
    assert context['profile_dict'] == kwargs['profile']


def test_profile_issuance_invalid_form_reports_field_error() -> None:
    """Invalid issuance forms report field errors and render the form again."""
    view = CertProfileIssuanceView()
    view.request = RequestFactory().post('/profiles/issue/')
    invalid_form = Mock(errors={'subject': ['invalid']})
    with (
        patch('pki.views.cert_profiles.messages.error') as error,
        patch('pki.views.cert_profiles.FormView.form_invalid', return_value=HttpResponse(status=400)) as invalid,
    ):
        response = view.form_invalid(invalid_form)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    error.assert_called_once()
    invalid.assert_called_once_with(invalid_form)


def test_profile_issuance_valid_form_redirects() -> None:
    """A valid issuance form that builds successfully redirects to profiles."""
    view = CertProfileIssuanceView()
    view.request = RequestFactory().post('/profiles/issue/')
    form = Mock()
    with patch('pki.views.cert_profiles.messages.success') as success:
        response = view.form_valid(form)

    form.get_certificate_builder.assert_called_once()
    success.assert_called_once()
    assert response.status_code == HTTPStatus.FOUND


def test_profile_issuance_builder_error_uses_invalid_path() -> None:
    """Builder errors are surfaced and routed through invalid-form handling."""
    view = CertProfileIssuanceView()
    view.request = RequestFactory().post('/profiles/issue/')
    form = Mock()
    form.get_certificate_builder.side_effect = ValueError('bad profile')
    with (
        patch('pki.views.cert_profiles.messages.error') as error,
        patch.object(view, 'form_invalid', return_value=HttpResponse(status=400)) as invalid,
    ):
        response = view.form_valid(form)

    assert response.status_code == HTTPStatus.BAD_REQUEST
    error.assert_called_once()
    invalid.assert_called_once_with(form)


def test_profile_viewset_uses_detail_serializer_only_for_retrieve() -> None:
    """The API uses the detailed serializer for retrieve and basic serializer otherwise."""
    view = CertProfileViewSet()
    view.action = 'retrieve'
    assert view.get_serializer_class() is CertProfileDetailSerializer
    view.action = 'list'
    assert view.get_serializer_class() is CertProfileSerializer


@pytest.mark.django_db
def test_profile_serializer_sets_credential_type_from_profile_json() -> None:
    """API-created profiles keep the model column in sync with the JSON type."""
    serializer = CertProfileSerializer(
        data={
            'unique_name': 'api-ca-profile',
            'profile_json': {
                'type': 'cert_profile',
                'credential_type': 'ca',
                'ext': {'basic_constraints': {'ca': True}},
                'validity': {'days': 3650},
            },
        }
    )

    assert serializer.is_valid(), serializer.errors
    profile = serializer.save()
    assert profile.credential_type == 'ca'


@pytest.mark.django_db
def test_profile_serializer_rejects_mismatched_ca_type() -> None:
    """The API rejects a CA type that does not issue a CA certificate."""
    serializer = CertProfileSerializer(
        data={
            'unique_name': 'api-fake-ca-profile',
            'profile_json': {
                'type': 'cert_profile',
                'credential_type': 'ca',
                'ext': {'basic_constraints': {'ca': False}},
            },
        }
    )

    assert not serializer.is_valid()
    assert 'profile_json' in serializer.errors


@pytest.mark.django_db
def test_profile_bulk_delete_get_redirects_without_selection() -> None:
    """Empty profile deletion selections redirect without rendering confirmation."""
    request = RequestFactory().get('/profiles/delete/')
    view = CertProfileBulkDeleteConfirmView()
    view.request = request
    view.get_queryset = Mock(return_value=Mock(exists=Mock(return_value=False)))
    with (
        patch('pki.views.cert_profiles.messages.error') as error,
        patch('pki.views.cert_profiles.HttpResponseRedirect', return_value=HttpResponse(status=302)) as redirect,
    ):
        response = view.get(request)

    assert response.status_code == HTTPStatus.FOUND
    error.assert_called_once()
    redirect.assert_called_once()


def test_api_rejects_deleting_a_profile_used_by_a_credential(tls_client_credential_instance):
    from rest_framework.exceptions import ValidationError

    profile = tls_client_credential_instance['issued_credential'].certificate_profile
    view = CertProfileViewSet()
    view.request = SimpleNamespace(user=None)
    with pytest.raises(ValidationError, match='referenced by issued credentials'):
        view.perform_destroy(profile)
    assert CertificateProfileModel.objects.filter(pk=profile.pk).exists()


@pytest.mark.django_db
def test_profile_config_view_renders_topology_form(admin_client, issuing_ca_instance) -> None:
    """The profile configuration view uses the topology layout and keeps builder hooks."""
    profile = CertificateProfileModel.objects.create(
        unique_name='topology-profile',
        profile_json={'type': 'cert_profile', 'subj': {}, 'ext': {}},
    )
    config, _created = CertificateAuthenticationConfig.objects.get_or_create(
        issuing_ca=issuing_ca_instance['issuing_ca']
    )
    config.certificate_profile = profile
    config.save(update_fields=['certificate_profile'])
    response = admin_client.get(reverse('pki:cert_profiles-details', args=[profile.pk]))
    assert response.status_code == HTTPStatus.OK
    content = response.content.decode()
    assert 'tp-boundary' in content
    assert 'id="certificate-profile-form"' in content
    assert 'id="profile-id"' in content
    assert 'id="json-editor"' in content
    assert 'id="profile-builder-trigger-btn"' in content
    assert 'id="profile-builder-sidebar"' in content
    assert 'id="profile-validation"' in content
    assert 'id="profile-preview"' in content
    assert 'name="display_name"' in content
    assert 'name="credential_type"' in content
    assert 'Referenced by issued credentials' in content
    assert response.context['profile_usage']['certificate_authentication_count'] == 1


@pytest.mark.django_db
def test_profile_config_new_view_offers_starters_and_clone(admin_client) -> None:
    """New profiles offer starter templates, and cloning preserves metadata with a unique name."""
    source = CertificateProfileModel.objects.create(
        unique_name='starter-source',
        display_name='Starter Source',
        credential_type=CertificateProfileModel.ProfileCredentialType.DOMAIN,
        profile_json={'type': 'cert_profile', 'credential_type': 'domain', 'subj': {}, 'ext': {}},
    )
    add_url = reverse('pki:cert_profiles-add')
    page = admin_client.get(add_url)
    assert page.status_code == HTTPStatus.OK
    content = page.content.decode()
    assert 'id="profile-template-select"' in content
    assert 'id="profile-starters"' in content
    assert 'TLS Server' in content
    assert page.context['is_new'] is True

    CertificateProfileModel.objects.create(unique_name='starter-source-copy', profile_json={'type': 'cert_profile'})
    clone_page = admin_client.get(add_url, {'clone': source.pk})
    assert clone_page.status_code == HTTPStatus.OK
    clone_form = clone_page.context['form']
    assert clone_page.context['is_new'] is True
    assert clone_form['unique_name'].value() == 'starter-source-copy-2'
    assert clone_form['display_name'].value() == 'Starter Source'
    assert clone_form['credential_type'].value() == 'domain'


@pytest.mark.django_db
def test_profile_json_validation_endpoint(admin_client) -> None:
    """The live validation endpoint reports errors and a readable summary."""
    url = reverse('pki:cert_profiles-validate')
    valid_profile = {
        'type': 'cert_profile',
        'display_name': 'Validated Profile',
        'credential_type': 'application',
        'subj': {'common_name': {'default': 'device.example', 'required': True}},
        'ext': {'basic_constraints': {'ca': False}},
        'validity': {'days': 10},
    }
    valid_response = admin_client.post(url, {'profile_json': json.dumps(valid_profile)})
    assert valid_response.status_code == HTTPStatus.OK
    valid_data = valid_response.json()
    assert valid_data['valid'] is True
    assert valid_data['errors'] == []
    summary = {item['label']: item['value'] for item in valid_data['summary']}
    assert summary['Display name'] == 'Validated Profile'
    assert summary['Validity'] == '10 days'
    assert 'basic constraints: ca: false' in summary['Extensions']

    template_validity = {
        'type': 'cert_profile',
        'validity': {'not_before': '{{ time.now }}', 'not_after': '9999-12-31T23:59:59Z'},
    }
    template_response = admin_client.post(url, {'profile_json': json.dumps(template_validity)})
    template_summary = {item['label']: item['value'] for item in template_response.json()['summary']}
    assert 'not before' in template_summary['Validity']
    assert 'not after' in template_summary['Validity']

    zero_duration = {'type': 'cert_profile', 'validity': {'duration': 'PT0S'}}
    zero_response = admin_client.post(url, {'profile_json': json.dumps(zero_duration)})
    assert zero_response.status_code == HTTPStatus.OK
    zero_summary = {item['label']: item['value'] for item in zero_response.json()['summary']}
    assert 'duration' in zero_summary['Validity']

    ca_profile = {
        'type': 'cert_profile',
        'credential_type': 'ca',
        'ext': {'basic_constraints': {'ca': False}},
    }
    invalid_response = admin_client.post(url, {'profile_json': json.dumps(ca_profile)})
    assert invalid_response.status_code == HTTPStatus.OK
    invalid_data = invalid_response.json()
    assert invalid_data['valid'] is False
    assert any('basic_constraints.ca=true' in error for error in invalid_data['errors'])

    malformed = admin_client.post(url, {'profile_json': '{not json'})
    assert malformed.status_code == HTTPStatus.OK
    assert malformed.json()['valid'] is False
    assert any('Invalid JSON format' in error for error in malformed.json()['errors'])


@pytest.mark.django_db
def test_profile_json_validation_respects_domain_profile_lock(admin_client, domain_instance) -> None:
    """Live validation rejects changing a credential type still locked by a domain."""
    profile = CertificateProfileModel.objects.create(
        unique_name='domain-locked-profile',
        credential_type=CertificateProfileModel.ProfileCredentialType.DOMAIN,
        profile_json={'type': 'cert_profile', 'credential_type': 'domain', 'subj': {}, 'ext': {}},
    )
    domain = domain_instance['domain']
    domain.domain_credential_profile = profile
    domain.save(update_fields=['domain_credential_profile'])
    changed_profile = {'type': 'cert_profile', 'credential_type': 'application', 'subj': {}, 'ext': {}}
    response = admin_client.post(
        reverse('pki:cert_profiles-validate'),
        {'profile_json': json.dumps(changed_profile), 'profile_id': str(profile.pk)},
    )
    data = response.json()
    assert data['valid'] is False
    assert any('used for domain credentials' in error for error in data['errors'])


@pytest.mark.django_db
def test_profile_usage_counts_gds_push_mappings(admin_client, tls_client_credential_instance) -> None:
    """The edit page reports profiles used as GDS Push certificate overrides."""
    profile = CertificateProfileModel.objects.create(
        unique_name='gds-mapping-profile',
        profile_json={'type': 'cert_profile', 'subj': {}, 'ext': {}},
    )
    GdsPushCertificateMapping.objects.create(
        device=tls_client_credential_instance['device'],
        issued_credential=tls_client_credential_instance['issued_credential'],
        certificate_group_id='group-1',
        certificate_type_id='type-1',
        profile_override=profile,
    )
    response = admin_client.get(reverse('pki:cert_profiles-details', args=[profile.pk]))
    assert response.status_code == HTTPStatus.OK
    assert response.context['profile_usage']['gds_push_mapping_count'] == 1


@pytest.mark.django_db
def test_profile_list_offers_duplicate(admin_client) -> None:
    """Certificate profile rows expose a duplicate action."""
    profile = CertificateProfileModel.objects.create(
        unique_name='duplicate-source', profile_json={'type': 'cert_profile'}
    )
    response = admin_client.get(reverse('pki:cert_profiles'))
    assert response.status_code == HTTPStatus.OK
    content = response.content.decode()
    assert f'{reverse("pki:cert_profiles-add")}?clone={profile.pk}' in content
