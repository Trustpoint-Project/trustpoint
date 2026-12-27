# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for certificate profile forms and profile-driven field generation."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.exceptions import ValidationError

from management.models import SecurityConfig
from pki.forms.cert_profiles import (
    CertificateIssuanceForm,
    CertProfileConfigForm,
    ProfileBasedFormFieldBuilder,
    _validity_days_from_components,
    check_validity_days_against_security_config,
)
from pki.models.cert_profile import CertificateProfileModel
from pki.serializer.cert_profile import CertProfileSerializer
from pki.util.cert_profile import enforce_profile_validity
from request.profile_validator import ProfileValidator
from request.request_context import ManualCredentialRequestContext

pytestmark = pytest.mark.django_db

SECONDS_PER_DAY = 86400


def _profile(**overrides: Any) -> dict[str, Any]:
    """Return a minimal valid certificate profile definition."""
    profile: dict[str, Any] = {
        'type': 'cert_profile',
        'display_name': 'Test Profile',
        'credential_type': 'application',
        'subj': {'cn': {'default': 'device.example'}},
        'validity': {'days': 10},
    }
    profile.update(overrides)
    return profile


class TestValidityComponents:
    """Conversion of validity components into days."""

    @pytest.mark.parametrize(
        ('kwargs', 'expected'),
        [
            ({'days': 2}, 2.0),
            ({'hours': 24}, 1.0),
            ({'minutes': 1440}, 1.0),
            ({'seconds': SECONDS_PER_DAY}, 1.0),
            ({'duration_seconds': SECONDS_PER_DAY}, 1.0),
            ({'days': 1, 'hours': 12}, 1.5),
            ({}, 0.0),
        ],
    )
    def test_components_are_summed_in_days(self, kwargs: dict[str, Any], expected: float) -> None:
        """Each supported component contributes its share of a day."""
        assert _validity_days_from_components(**kwargs) == pytest.approx(expected)


@pytest.mark.parametrize(
    ('policy', 'expected_days', 'disabled'),
    [
        ({}, 10, True),
        ({'validity': {'days': 10, 'mutable': True}}, 3, False),
        ({'mutable': True}, 3, False),
        ({'mutable': True, 'validity': {'days': 10, 'mutable': False}}, 10, True),
    ],
)
def test_manual_issuance_validity_reaches_signed_certificate(
    policy: dict[str, Any],
    expected_days: int,
    *,
    disabled: bool,
) -> None:
    """Manual validity survives form building and authorization's second profile validation."""
    profile_json = _profile(**policy)
    form = CertificateIssuanceForm(profile_json, data={'days': 3})
    assert form.fields['days'].disabled is disabled
    assert form.is_valid(), form.errors

    context = ManualCredentialRequestContext(
        certificate_profile_model=CertificateProfileModel(profile_json=json.dumps(profile_json)),
    )
    context.cert_requested = form.get_certificate_builder(request_context=context)
    ProfileValidator.validate(context)

    key = ec.generate_private_key(ec.SECP256R1())
    builder = context.cert_requested_profile_validated
    assert builder is not None
    cert = builder.public_key(key.public_key()).issuer_name(x509.Name([])).serial_number(1).sign(key, hashes.SHA256())
    # Relative validity includes the converter's one-hour backdate for clock skew.
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == timedelta(days=expected_days, hours=1)


def test_manual_mutable_validity_respects_security_policy() -> None:
    """Enabling validity edits still enforces the maximum certificate lifetime."""
    SecurityConfig.objects.all().delete()
    SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)
    form = CertificateIssuanceForm(_profile(validity={'days': 10, 'mutable': True}), data={'days': 31})

    assert not form.is_valid()
    assert 'exceeds the maximum' in str(form.errors)


def test_ca_profile_request_is_not_limited() -> None:
    """A CA profile request may exceed the application certificate validity limit."""
    SecurityConfig.objects.all().delete()
    SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)
    form = CertificateIssuanceForm(
        _profile(
            credential_type='ca',
            ext={'basic_constraints': {'ca': True}},
            validity={'days': 3650},
        ),
        data={},
    )

    assert form.is_valid(), form.errors


class TestValidityPolicyCheck:
    """Validity limits enforced by the active security policy."""

    def test_no_config_permits_any_validity(self) -> None:
        """Without a security config no validity limit is enforced."""
        SecurityConfig.objects.all().delete()

        assert check_validity_days_against_security_config(3650) is None

    def test_unset_limit_permits_any_validity(self) -> None:
        """A config without a maximum permits any validity."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=None)

        assert check_validity_days_against_security_config(3650) is None

    def test_validity_above_limit_is_rejected(self) -> None:
        """A validity above the configured maximum is rejected."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)

        with pytest.raises(ValidationError, match='exceeds the maximum'):
            check_validity_days_against_security_config(31)

    def test_validity_at_limit_is_permitted(self) -> None:
        """A validity exactly at the maximum is still permitted."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)

        assert check_validity_days_against_security_config(30) is None

    def test_domain_validity_above_limit_is_rejected(self) -> None:
        """Domain certificates are covered by the policy limit."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)

        with pytest.raises(ValidationError, match='exceeds the maximum'):
            check_validity_days_against_security_config(31, credential_type='domain')

    def test_ca_and_traceability_validity_is_not_limited(self) -> None:
        """CA and traceability certificates are exempt from the policy limit."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)

        assert check_validity_days_against_security_config(3650, credential_type='ca') is None
        assert check_validity_days_against_security_config(3650, credential_type='traceability_credential') is None


class TestCertProfileConfigForm:
    """Certificate profile creation and update form."""

    def test_valid_profile_is_accepted_and_metadata_extracted(self) -> None:
        """A valid profile is stored with its display name and credential type."""
        form = CertProfileConfigForm(data={'unique_name': 'valid_profile', 'profile_json': json.dumps(_profile())})

        assert form.is_valid(), form.errors
        profile = form.save()
        assert profile.display_name == 'Test Profile'
        assert profile.credential_type == 'application'

    def test_dict_profile_input_is_accepted(self) -> None:
        """A profile supplied as a mapping is handled like JSON text."""
        form = CertProfileConfigForm(data={'unique_name': 'dict_profile', 'profile_json': _profile()})

        assert form.is_valid(), form.errors

    def test_malformed_json_is_rejected(self) -> None:
        """Syntactically invalid JSON is reported on the profile field."""
        form = CertProfileConfigForm(data={'unique_name': 'bad_json', 'profile_json': '{not json'})

        assert not form.is_valid()
        assert 'profile_json' in form.errors

    def test_semantically_invalid_profile_is_rejected(self) -> None:
        """JSON that is not a certificate profile is rejected."""
        form = CertProfileConfigForm(
            data={'unique_name': 'bad_profile', 'profile_json': json.dumps({'type': 'not_a_profile'})}
        )

        assert not form.is_valid()
        assert 'not a valid certificate profile' in str(form.errors['profile_json'])

    def test_duplicate_name_is_rejected(self) -> None:
        """A profile name that is already taken is rejected."""
        CertificateProfileModel.objects.create(unique_name='taken_profile', profile_json={'type': 'cert_profile'})
        form = CertProfileConfigForm(data={'unique_name': 'taken_profile', 'profile_json': json.dumps(_profile())})

        assert not form.is_valid()
        assert 'already taken' in str(form.errors['unique_name'])

    def test_form_metadata_fields_update_profile_json(self) -> None:
        """Display name and credential type inputs stay in sync with profile JSON."""
        form = CertProfileConfigForm(
            data={
                'unique_name': 'synced_profile',
                'display_name': 'Synced Profile',
                'credential_type': 'domain',
                'profile_json': json.dumps(_profile()),
            }
        )

        assert form.is_valid(), form.errors
        profile = form.save()
        stored = json.loads(profile.profile_json)
        assert profile.display_name == 'Synced Profile'
        assert profile.credential_type == 'domain'
        assert stored['display_name'] == 'Synced Profile'
        assert stored['credential_type'] == 'domain'

    def test_existing_profile_keeps_its_own_name(self) -> None:
        """Editing a profile does not clash with its own stored name."""
        profile = CertificateProfileModel.objects.create(
            unique_name='editable_profile', profile_json={'type': 'cert_profile'}
        )
        form = CertProfileConfigForm(
            data={'unique_name': 'editable_profile', 'profile_json': json.dumps(_profile())},
            instance=profile,
        )

        assert form.is_valid(), form.errors

    def test_profile_validity_beyond_policy_is_rejected(self) -> None:
        """A profile whose validity exceeds the policy maximum is rejected."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=5)
        form = CertProfileConfigForm(
            data={
                'unique_name': 'too_long_profile',
                'profile_json': json.dumps(_profile(validity={'days': 100})),
            }
        )

        assert not form.is_valid()
        assert 'exceeds the maximum' in str(form.errors['profile_json'])

    def test_ca_profile_validity_beyond_policy_is_accepted(self) -> None:
        """CA profiles are exempt from the maximum certificate validity policy."""
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)
        form = CertProfileConfigForm(
            data={
                'unique_name': 'ca_profile',
                'profile_json': json.dumps(
                    _profile(
                        credential_type='ca',
                        ext={'basic_constraints': {'ca': True}},
                        validity={'days': 3650},
                    )
                ),
            }
        )

        assert form.is_valid(), form.errors

    def test_ca_type_requires_ca_basic_constraints(self) -> None:
        """A CA credential type without a CA BasicConstraints extension is rejected."""
        form = CertProfileConfigForm(
            data={
                'unique_name': 'fake_ca_profile',
                'profile_json': json.dumps(
                    _profile(
                        credential_type='ca',
                        ext={'basic_constraints': {'ca': False}},
                        validity={'days': 3650},
                    )
                ),
            }
        )

        assert not form.is_valid()
        assert 'basic_constraints.ca=true' in str(form.errors['profile_json'])

    def test_ca_basic_constraints_require_ca_type(self) -> None:
        """A CA BasicConstraints extension requires the CA credential type."""
        form = CertProfileConfigForm(
            data={
                'unique_name': 'untyped_ca_profile',
                'profile_json': json.dumps(
                    _profile(
                        credential_type='application',
                        ext={'basic_constraints': {'ca': True}},
                        validity={'days': 3650},
                    )
                ),
            }
        )

        assert not form.is_valid()
        assert 'basic_constraints.ca=true' in str(form.errors['profile_json'])


class TestProfileBasedFormFieldBuilder:
    """Form fields generated from a certificate profile."""

    def _builder_profile(self, **overrides: Any) -> dict[str, Any]:
        """Return a normalized profile as consumed by the field builder."""
        profile: dict[str, Any] = {
            'type': 'cert_profile',
            'display_name': 'Test Profile',
            'subject': {'common_name': {'default': 'device.example'}},
            'validity': {'days': 7},
        }
        profile.update(overrides)
        return profile

    def test_subject_fields_are_built_from_profile(self) -> None:
        """Subject entries in the profile become form fields."""
        fields = ProfileBasedFormFieldBuilder(self._builder_profile()).build_all_fields()

        assert 'common_name' in fields
        assert fields['common_name'].initial == 'device.example'

    def test_required_subject_field_is_marked_required(self) -> None:
        """A required subject entry produces a required field with a badge."""
        profile = self._builder_profile(subject={'common_name': {'required': True, 'default': 'device.example'}})

        fields = ProfileBasedFormFieldBuilder(profile).build_all_fields()

        assert fields['common_name'].required is True
        assert 'Required' in str(fields['common_name'].label)

    def test_immutable_field_is_disabled(self) -> None:
        """A non-mutable subject entry is rendered as disabled."""
        profile = self._builder_profile(subject={'common_name': {'mutable': False, 'default': 'fixed.example'}})

        fields = ProfileBasedFormFieldBuilder(profile).build_all_fields()

        assert fields['common_name'].disabled is True

    def test_country_field_is_limited_to_two_characters(self) -> None:
        """Country entries are constrained to a two-letter code."""
        profile = self._builder_profile(subject={'country_name': {'default': 'DE'}})

        fields = ProfileBasedFormFieldBuilder(profile).build_all_fields()

        assert fields['country_name'].min_length == 2
        assert fields['country_name'].max_length == 2

    def test_wildcard_subject_builds_all_known_fields(self) -> None:
        """A wildcard subject exposes the full set of supported attributes."""
        profile = self._builder_profile(subject={'allow': '*'})

        fields = ProfileBasedFormFieldBuilder(profile).build_all_fields()

        assert 'common_name' in fields
        assert len(fields) > 2

    def test_san_fields_are_built_from_profile(self) -> None:
        """SAN entries in the profile become form fields."""
        profile = self._builder_profile(
            extensions={
                'subject_alternative_name': {
                    'dns_names': {'default': ['device.example', 'alt.example']},
                    'critical': False,
                }
            }
        )

        fields = ProfileBasedFormFieldBuilder(profile).build_all_fields()

        assert fields['dns_names'].initial == 'device.example, alt.example'

    def test_validity_fields_are_built_from_profile(self) -> None:
        """Validity components in the profile become form fields."""
        fields = ProfileBasedFormFieldBuilder(self._builder_profile()).build_all_fields()

        assert fields['days'].initial == 7


class TestValidityPolicyEnforcement:
    """Absolute validity and API-created profiles are checked by the same policy."""

    @staticmethod
    def _absolute_validity() -> dict[str, Any]:
        return {
            'not_before': datetime(2026, 1, 1, tzinfo=UTC),
            'not_after': datetime(2126, 1, 1, tzinfo=UTC),
        }

    @pytest.fixture(autouse=True)
    def limit_policy(self) -> None:
        SecurityConfig.objects.all().delete()
        SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=30)

    def test_absolute_dates_count_toward_the_limit(self) -> None:
        """A hundred-year absolute window exceeds a 30-day policy."""
        with pytest.raises(ValueError, match='exceeds the maximum'):
            enforce_profile_validity(self._absolute_validity(), 'application')

    def test_api_profile_with_absolute_validity_is_rejected(self) -> None:
        """The REST serializer applies the limit at save time."""
        serializer = CertProfileSerializer(
            data={
                'unique_name': 'absolute-validity',
                'display_name': 'Absolute validity',
                'profile_json': _profile(validity=self._absolute_validity()),
            }
        )

        assert not serializer.is_valid()
        assert 'profile_json' in serializer.errors

    def test_ca_profiles_remain_exempt(self) -> None:
        """CA and traceability profiles are not subject to the application limit."""
        enforce_profile_validity(self._absolute_validity(), 'ca')
        enforce_profile_validity(self._absolute_validity(), 'traceability_credential')
