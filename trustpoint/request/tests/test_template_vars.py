# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Unit tests for the template variable resolver."""

from __future__ import annotations

import uuid
from unittest.mock import Mock

import pytest

from pki.forms.cert_profiles import CertificateIssuanceForm
from request.request_context import BaseRequestContext
from request.template_vars import (
    TemplateVariableResolver,
    resolve_template_variables,
)

_build_variable_map = TemplateVariableResolver._build_variable_map
_resolve_recursively = TemplateVariableResolver._resolve_recursively
_resolve_string = TemplateVariableResolver._resolve_string


@pytest.mark.parametrize(
    'context_kwargs',
    [{'with_device': False}, {'with_domain': False}, {'domain_name': 'example.org/other'}, {'domain_name': 'UPPER'}],
)
def test_spiffe_uri_template_rejects_missing_or_invalid_components(context_kwargs):
    template = 'spiffe://{{ domain.unique_name }}/device/{{ device.rfc_4122_uuid }}'
    request = {'extensions': {'subject_alternative_name': {'uris': [template]}}}
    with pytest.raises(ValueError, match='SPIFFE URI template'):
        resolve_template_variables(request, _make_context(**context_kwargs))


def _make_context(
    *,
    device_uuid: uuid.UUID | None = None,
    device_cn: str = 'test-device',
    device_serial: str = 'SN-001',
    domain_name: str = 'test-domain',
    with_device: bool = True,
    with_domain: bool = True,
) -> BaseRequestContext:
    """Create a minimal BaseRequestContext with mocked device / domain."""
    ctx = BaseRequestContext()
    if with_device:
        device = Mock()
        device.rfc_4122_uuid = device_uuid or uuid.UUID('550e8400-e29b-41d4-a716-446655440000')
        device.common_name = device_cn
        device.serial_number = device_serial
        device.pk = 7
        device.get_device_type_display.return_value = 'Generic Device'
        device.ip_address = '192.0.2.10'
        device.opc_ua_gds_push_config.opc_server_port = 4840
        ctx.device = device
    if with_domain:
        domain = Mock()
        domain.unique_name = domain_name
        domain.issuing_ca.unique_name = 'issuing-ca'
        domain.organization = None
        ctx.domain = domain
    return ctx


class TestBuildVariableMap:
    """Tests for _build_variable_map."""

    def test_full_context(self):
        ctx = _make_context()
        variables = _build_variable_map(ctx)
        assert variables['device.rfc_4122_uuid'] == '550e8400-e29b-41d4-a716-446655440000'
        assert variables['device.common_name'] == 'test-device'
        assert variables['device.serial_number'] == 'SN-001'
        assert variables['domain.unique_name'] == 'test-domain'
        assert variables['device.id'] == '7'
        assert variables['device.device_type'] == 'Generic Device'
        assert variables['device.ip_address'] == '192.0.2.10'
        assert variables['device.opc_server_port'] == '4840'
        assert variables['domain.issuing_ca'] == 'issuing-ca'
        assert 'time.date' in variables
        assert variables['time.timestamp'].isdigit()

    def test_optional_fields_empty_when_unset(self):
        ctx = _make_context()
        ctx.device.ip_address = None
        ctx.device.opc_ua_gds_push_config.opc_server_port = 0
        ctx.domain.issuing_ca = None
        variables = _build_variable_map(ctx)
        assert variables['device.ip_address'] == ''
        assert variables['device.opc_server_port'] == ''
        assert variables['domain.issuing_ca'] == ''

    def test_organization_values_added_when_domain_has_organization(self):
        ctx = _make_context()
        ctx.domain.organization = Mock(
            organization='Example Corp',
            organization_unit='Engineering',
            country='DE',
            state='Berlin',
            locality='Berlin',
        )

        variables = _build_variable_map(ctx)

        assert variables['domain.organization'] == 'Example Corp'
        assert variables['domain.organization_unit'] == 'Engineering'
        assert variables['domain.country'] == 'DE'
        assert variables['domain.state'] == 'Berlin'
        assert variables['domain.locality'] == 'Berlin'

    def test_organization_values_empty_without_domain_organization(self) -> None:
        """Organization variables are present as empty values when no organization is assigned."""
        ctx = _make_context()

        variables = _build_variable_map(ctx)

        assert variables['domain.organization'] == ''
        assert variables['domain.organization_unit'] == ''
        assert variables['domain.country'] == ''
        assert variables['domain.state'] == ''
        assert variables['domain.locality'] == ''

    def test_organization_placeholders_are_dropped_without_domain_organization(self) -> None:
        """Placeholders resolving to empty values are omitted, since empty DN values are invalid X.509."""
        ctx = _make_context()
        profile_data = {
            'subject': {
                'common_name': 'device',
                'organization_name': '{{ domain.organization }}',
                'organizational_unit_name': '{{ domain.organization_unit }}',
                'country_name': '{{ domain.country }}',
                'state_or_province_name': '{{ domain.state }}',
                'locality_name': '{{ domain.locality }}',
            },
        }

        resolved = resolve_template_variables(profile_data, ctx)

        assert resolved['subject'] == {'common_name': 'device'}

    @pytest.mark.parametrize('with_domain', [False, True])
    def test_resolved_profile_without_organization_builds_certificate_subject(self, with_domain: bool) -> None:
        """Regression: empty organization values must not break building the X.509 subject."""
        from pki.util.cert_req_converter import JSONCertRequestConverter

        ctx = _make_context(with_domain=with_domain)
        request = {
            'type': 'cert_request',
            'subject': {
                'common_name': 'device',
                'organization_name': '{{ domain.organization }}',
                'country_name': '{{ domain.country }}',
            },
            'validity': {'days': 10},
        }

        builder = JSONCertRequestConverter.from_json(resolve_template_variables(request, ctx))

        assert builder._subject_name.rfc4514_string() == 'CN=device'

    def test_no_device(self):
        ctx = _make_context(with_device=False)
        variables = _build_variable_map(ctx)
        assert variables['device.rfc_4122_uuid'] == ''
        assert variables['device.common_name'] == ''
        assert 'domain.unique_name' in variables

    def test_no_domain(self):
        ctx = _make_context(with_domain=False)
        variables = _build_variable_map(ctx)
        assert 'device.rfc_4122_uuid' in variables
        assert variables['domain.unique_name'] == ''

    def test_empty_context(self):
        ctx = _make_context(with_device=False, with_domain=False)
        variables = _build_variable_map(ctx)
        # time.now is always present even without device/domain
        assert 'time.now' in variables
        assert variables['device.rfc_4122_uuid'] == ''
        assert variables['domain.unique_name'] == ''


class TestResolveString:
    """Tests for _resolve_string."""

    def test_single_variable(self):
        variables = {'device.rfc_4122_uuid': '550e8400-e29b-41d4-a716-446655440000'}
        result = _resolve_string('spiffe://trustpoint/device/{{ device.rfc_4122_uuid }}', variables)
        assert result == 'spiffe://trustpoint/device/550e8400-e29b-41d4-a716-446655440000'

    def test_multiple_variables(self):
        variables = {
            'device.rfc_4122_uuid': 'abc-123',
            'domain.unique_name': 'my-domain',
        }
        result = _resolve_string('spiffe://{{ domain.unique_name }}/device/{{ device.rfc_4122_uuid }}', variables)
        assert result == 'spiffe://my-domain/device/abc-123'

    def test_no_variables(self):
        result = _resolve_string('plain-string-without-vars', {})
        assert result == 'plain-string-without-vars'

    def test_unresolved_variable_left_as_is(self):
        result = _resolve_string('{{ unknown.field }}', {})
        assert result == '{{ unknown.field }}'

    def test_whitespace_tolerance(self):
        variables = {'device.rfc_4122_uuid': 'test-uuid'}
        assert _resolve_string('{{device.rfc_4122_uuid}}', variables) == 'test-uuid'
        assert _resolve_string('{{  device.rfc_4122_uuid  }}', variables) == 'test-uuid'
        assert _resolve_string('{{ device.rfc_4122_uuid }}', variables) == 'test-uuid'


@pytest.mark.parametrize('with_domain', [False, True])
def test_certificate_form_clears_unavailable_defaults(with_domain: bool) -> None:
    """TLS and device forms display missing organization values as empty inputs."""
    ctx = _make_context(with_device=False, with_domain=with_domain)
    subject_variables = {
        'organization_name': 'domain.organization',
        'organizational_unit_name': 'domain.organization_unit',
        'country_name': 'domain.country',
        'state_or_province_name': 'domain.state',
        'locality_name': 'domain.locality',
        'serial_number': 'device.serial_number',
    }
    profile = {
        'type': 'cert_profile',
        'subj': {
            'common_name': {'default': 'tls.example'},
            **{field: {'default': '{{ ' + variable + ' }}'} for field, variable in subject_variables.items()},
        },
        'validity': {'days': 10},
    }

    form = CertificateIssuanceForm(profile, domain=ctx.domain)

    assert form['common_name'].value() == 'tls.example'
    for field in subject_variables:
        assert form[field].value() == ''
        assert '{{' not in str(form[field])


class TestResolveRecursively:
    """Tests for _resolve_recursively."""

    def test_nested_dict(self):
        variables = {'device.rfc_4122_uuid': 'test-uuid'}
        data = {
            'ext': {
                'subject_alternative_name': {
                    'uris': ['spiffe://tp/{{ device.rfc_4122_uuid }}'],
                },
            },
        }
        result = _resolve_recursively(data, variables)
        assert result['ext']['subject_alternative_name']['uris'] == ['spiffe://tp/test-uuid']

    def test_list_of_strings(self):
        variables = {'device.rfc_4122_uuid': 'uuid-val'}
        data = ['{{ device.rfc_4122_uuid }}', 'literal']
        result = _resolve_recursively(data, variables)
        assert result == ['uuid-val', 'literal']

    def test_non_string_values_unchanged(self):
        variables = {'device.rfc_4122_uuid': 'test'}
        data = {'number': 42, 'flag': True, 'nothing': None}
        result = _resolve_recursively(data, variables)
        assert result == {'number': 42, 'flag': True, 'nothing': None}

    def test_original_not_mutated(self):
        variables = {'device.rfc_4122_uuid': 'new-val'}
        data = {'uri': '{{ device.rfc_4122_uuid }}'}
        result = _resolve_recursively(data, variables)
        assert result['uri'] == 'new-val'
        assert data['uri'] == '{{ device.rfc_4122_uuid }}'


class TestResolveTemplateVariables:
    """Tests for the public resolve_template_variables entry-point."""

    def test_spiffe_uri_substitution(self):
        ctx = _make_context(
            device_uuid=uuid.UUID('12345678-1234-1234-1234-123456789abc'),
            domain_name='margo',
        )
        data = {
            'subject': {'common_name': 'my-device'},
            'ext': {
                'subject_alternative_name': {
                    'uris': [
                        'spiffe://trustpoint/{{ domain.unique_name }}/device/{{ device.rfc_4122_uuid }}',
                    ],
                },
            },
        }
        result = resolve_template_variables(data, ctx)
        assert result['ext']['subject_alternative_name']['uris'] == [
            'spiffe://trustpoint/margo/device/12345678-1234-1234-1234-123456789abc',
        ]
        # subject unchanged
        assert result['subject'] == {'common_name': 'my-device'}

    def test_missing_context_drops_empty_values(self):
        ctx = _make_context(with_device=False, with_domain=False)
        data = {'uri': '{{ device.rfc_4122_uuid }}'}
        result = resolve_template_variables(data, ctx)
        assert result == {}

    def test_mixed_literal_and_template(self):
        ctx = _make_context(device_cn='my-device')
        data = {
            'ext': {
                'subject_alternative_name': {
                    'dns_names': ['example.com'],
                    'uris': [
                        'spiffe://tp/{{ device.rfc_4122_uuid }}',
                        'https://literal.example.com',
                    ],
                },
            },
        }
        result = resolve_template_variables(data, ctx)
        assert result['ext']['subject_alternative_name']['dns_names'] == ['example.com']
        assert result['ext']['subject_alternative_name']['uris'][0] == (
            'spiffe://tp/550e8400-e29b-41d4-a716-446655440000'
        )
        assert result['ext']['subject_alternative_name']['uris'][1] == 'https://literal.example.com'

    def test_device_common_name_in_subject(self):
        ctx = _make_context(device_cn='edge-gateway-01')
        data = {
            'subject': {
                'common_name': '{{ device.common_name }}',
            },
        }
        result = resolve_template_variables(data, ctx)
        assert result['subject']['common_name'] == 'edge-gateway-01'

    def test_original_data_not_mutated(self):
        ctx = _make_context()
        data = {
            'ext': {
                'subject_alternative_name': {
                    'uris': ['spiffe://tp/{{ device.rfc_4122_uuid }}'],
                },
            },
        }
        resolve_template_variables(data, ctx)
        # Original must be unchanged
        assert data['ext']['subject_alternative_name']['uris'] == ['spiffe://tp/{{ device.rfc_4122_uuid }}']
