# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Unit tests for authentication components."""

import datetime
from unittest.mock import Mock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from django.test import RequestFactory
from pki.models import IssuedCredentialModel

from request.authentication.base import (
    AuthenticationComponent,
    ClientCertificateAuthentication,
    CompositeAuthentication,
)
from request.authentication.est import UsernamePasswordAuthentication
from request.authentication.rest import RestUsernamePasswordAuthentication
from request.request_context import (
    BaseRequestContext,
    CmpBaseRequestContext,
    EstBaseRequestContext,
    HttpBaseRequestContext,
    RestBaseRequestContext,
)
from request.security_hardening import authenticate_cmp_request


class TestUsernamePasswordAuthentication:
    """Test cases for UsernamePasswordAuthentication."""

    def setup_method(self):
        """Set up test fixtures."""
        self.auth = UsernamePasswordAuthentication()
        self.context = Mock(spec=EstBaseRequestContext)

    def test_authenticate_success(self, est_device_without_onboarding):
        """Test successful username/password authentication."""
        device = est_device_without_onboarding['device']
        self.context.est_username = device.common_name
        self.context.est_password = device.no_onboarding_config.est_password

        self.auth.authenticate(self.context)

        assert self.context.device == device

    def test_authenticate_invalid_password(self, device_instance):
        """Test authentication with invalid password."""
        device = device_instance['device']
        self.context.est_username = device.common_name
        self.context.est_password = 'wrongpass'

        try:
            self.auth.authenticate(self.context)
            assert False, 'Expected ValueError to be raised'
        except ValueError as e:
            assert 'Authentication failed: Invalid username or password.' in str(e)

    def test_authenticate_invalid_username(self, est_device_without_onboarding):
        """Test authentication with invalid username."""
        device = est_device_without_onboarding['device']
        self.context.est_username = 'wronguser'
        self.context.est_password = device.no_onboarding_config.est_password

        try:
            self.auth.authenticate(self.context)
            assert False, 'Expected ValueError to be raised'
        except ValueError as e:
            assert 'Authentication failed: Invalid username or password.' in str(e)

    def test_authenticate_missing_credentials(self):
        """Test authentication with missing credentials."""
        self.context.est_username = None
        self.context.est_password = None

        result = self.auth.authenticate(self.context)

        assert result is None

    def test_authenticate_missing_username(self, est_device_without_onboarding):
        """Test authentication with missing username."""
        device = est_device_without_onboarding['device']
        self.context.est_username = None
        self.context.est_password = device.no_onboarding_config.est_password

        result = self.auth.authenticate(self.context)

        assert result is None

    def test_authenticate_missing_password(self, device_instance):
        """Test authentication with missing password."""
        device = device_instance['device']
        self.context.est_username = device.common_name
        self.context.est_password = None

        result = self.auth.authenticate(self.context)

        assert result is None


class TestRestUsernamePasswordAuthentication:
    """Test cases for REST username/password authentication."""

    def setup_method(self):
        """Set up test fixtures."""
        self.auth = RestUsernamePasswordAuthentication()
        self.context = Mock(spec=RestBaseRequestContext)

    def test_authenticate_success(self, est_device_without_onboarding):
        """Test successful REST username/password authentication."""
        device = est_device_without_onboarding['device']
        self.context.rest_username = device.common_name
        self.context.rest_password = device.no_onboarding_config.est_password

        self.auth.authenticate(self.context)

        assert self.context.device == device


class TestClientCertificateAuthentication:
    """Test cases for ClientCertificateAuthentication."""

    def setup_method(self):
        """Set up test fixtures."""
        self.auth = ClientCertificateAuthentication()
        self.context = Mock(spec=BaseRequestContext)

    def test_authenticate_success(self, domain_credential_est_onboarding):
        """Test successful client certificate authentication."""
        device = domain_credential_est_onboarding['device']
        domain_credential = domain_credential_est_onboarding['domain_credential']
        client_cert = domain_credential.credential.get_certificate()

        self.context.client_certificate = client_cert

        self.auth.authenticate(self.context)

        assert self.context.device == device

    def test_authenticate_credential_not_found(self):
        """Test authentication when credential is not found."""
        mock_cert = Mock()
        self.context.client_certificate = mock_cert

        with patch.object(
            IssuedCredentialModel, 'get_credential_for_certificate', side_effect=IssuedCredentialModel.DoesNotExist()
        ):
            try:
                self.auth.authenticate(self.context)
                assert False, 'Expected ValueError to be raised'
            except ValueError:
                pass

    def test_authenticate_invalid_credential(self, domain_credential_est_onboarding, rsa_private_key):
        """Test authentication with invalid credential."""

        invalid_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Invalid Certificate')]))
            .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Invalid Certificate')]))
            .public_key(rsa_private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(tz=datetime.UTC) - datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.now(tz=datetime.UTC) + datetime.timedelta(days=365))
            .sign(rsa_private_key, hashes.SHA256())
        )

        self.context.client_certificate = invalid_cert

        try:
            self.auth.authenticate(self.context)
            assert False, 'Expected ValueError to be raised'
        except ValueError:
            pass

    def test_authenticate_no_client_certificate(self):
        """Test authentication with no client certificate."""
        self.context.client_certificate = None

        result = self.auth.authenticate(self.context)

        assert result is None


# TODO (FHK): Write tests for IDevID auth and reenrollment


class _SetDeviceAuthentication(AuthenticationComponent):
    """Test component that marks authentication as successful by setting a device."""

    def __init__(self, device):
        self._device = device

    def authenticate(self, context):
        context.device = self._device


@pytest.mark.django_db
def test_composite_authentication_ignores_forwarded_header_from_untrusted_peer(device_instance):
    """Forwarded headers are ignored unless the direct peer is a trusted proxy."""
    device = device_instance['device']
    device.ip_address = None
    device.save(update_fields=['ip_address'])

    request = RequestFactory().post('/')
    request.META['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 10.0.0.8'
    request.META['REMOTE_ADDR'] = '10.0.0.8'

    context = HttpBaseRequestContext(raw_message=request)
    auth = CompositeAuthentication()
    auth.add(_SetDeviceAuthentication(device))

    auth.authenticate(context)

    device.refresh_from_db()
    assert device.ip_address == '10.0.0.8'


@pytest.mark.django_db
def test_composite_authentication_prefers_real_ip_over_forwarded_for(device_instance):
    """The client-supplied X-Forwarded-For prefix must not override X-Real-IP."""
    device = device_instance['device']
    device.ip_address = None
    device.save(update_fields=['ip_address'])

    request = RequestFactory().post('/')
    request.META['HTTP_X_REAL_IP'] = '198.51.100.7'
    request.META['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 10.0.0.8'
    request.META['REMOTE_ADDR'] = '127.0.0.1'

    context = HttpBaseRequestContext(raw_message=request)
    auth = CompositeAuthentication()
    auth.add(_SetDeviceAuthentication(device))

    auth.authenticate(context)

    device.refresh_from_db()
    assert device.ip_address == '198.51.100.7'


@pytest.mark.django_db
def test_composite_authentication_updates_device_ip_from_remote_addr(device_instance):
    """Ensure authenticated requests persist REMOTE_ADDR when X-Forwarded-For is absent."""
    device = device_instance['device']
    device.ip_address = None
    device.save(update_fields=['ip_address'])

    request = RequestFactory().post('/')
    request.META.pop('HTTP_X_FORWARDED_FOR', None)
    request.META['REMOTE_ADDR'] = '198.51.100.7'

    context = HttpBaseRequestContext(raw_message=request)
    auth = CompositeAuthentication()
    auth.add(_SetDeviceAuthentication(device))

    auth.authenticate(context)

    device.refresh_from_db()
    assert device.ip_address == '198.51.100.7'


@pytest.mark.django_db
def test_cmp_authentication_records_client_ip_on_device(device_instance):
    """CMP authentication records the client IP after authentication succeeds."""
    device = device_instance['device']
    device.ip_address = None
    device.save(update_fields=['ip_address'])

    request = RequestFactory().post('/')
    request.META['REMOTE_ADDR'] = '198.51.100.9'
    context = CmpBaseRequestContext(raw_message=request)

    def authenticate_cmp(ctx: CmpBaseRequestContext) -> None:
        ctx.device = device

    with patch('request.security_hardening._authenticate_cmp_request', side_effect=authenticate_cmp):
        authenticate_cmp_request(context)

    device.refresh_from_db()
    assert device.ip_address == '198.51.100.9'
