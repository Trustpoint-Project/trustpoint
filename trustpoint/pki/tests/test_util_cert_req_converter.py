# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for pki.util.cert_req_converter module."""

from __future__ import annotations

import datetime
import ipaddress

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pki.util.cert_profile import JSONProfileVerifier
from pki.util.cert_req_converter import (
    JSONCertRequestCommandExtractor,
    JSONCertRequestConverter,
)
from request.template_vars import TemplateVariableResolver


@pytest.fixture
def private_key() -> rsa.RSAPrivateKey:
    """Generate a test RSA private key."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def basic_csr(private_key: rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
    """Create a basic CSR for testing."""
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'California'),
            x509.NameAttribute(NameOID.LOCALITY_NAME, 'San Francisco'),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Test Org'),
            x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com'),
        ]
    )

    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(private_key, hashes.SHA256())
    return csr


class TestJSONCertRequestConverterSANValueToJson:
    """Test _san_value_to_json method."""

    def test_san_with_dns_names(self) -> None:
        """Test SAN conversion with DNS names."""
        san = x509.SubjectAlternativeName(
            [
                x509.DNSName('example.com'),
                x509.DNSName('www.example.com'),
            ]
        )

        result = JSONCertRequestConverter._san_value_to_json(san)

        assert 'dns_names' in result
        assert result['dns_names'] == ['example.com', 'www.example.com']

    def test_san_with_rfc822_names(self) -> None:
        """Test SAN conversion with email addresses."""
        san = x509.SubjectAlternativeName(
            [
                x509.RFC822Name('test@example.com'),
                x509.RFC822Name('admin@example.com'),
            ]
        )

        result = JSONCertRequestConverter._san_value_to_json(san)

        assert 'rfc822_names' in result
        assert result['rfc822_names'] == ['test@example.com', 'admin@example.com']

    def test_san_with_uris(self) -> None:
        """Test SAN conversion with URIs."""
        san = x509.SubjectAlternativeName(
            [
                x509.UniformResourceIdentifier('https://example.com'),
                x509.UniformResourceIdentifier('https://www.example.com'),
            ]
        )

        result = JSONCertRequestConverter._san_value_to_json(san)

        assert 'uris' in result
        assert result['uris'] == ['https://example.com', 'https://www.example.com']

    def test_san_with_ip_addresses(self) -> None:
        """Test SAN conversion with IP addresses."""
        san = x509.SubjectAlternativeName(
            [
                x509.IPAddress(ipaddress.IPv4Address('192.168.1.1')),
                x509.IPAddress(ipaddress.IPv6Address('2001:db8::1')),
            ]
        )

        result = JSONCertRequestConverter._san_value_to_json(san)

        assert 'ip_addresses' in result
        assert '192.168.1.1' in result['ip_addresses']
        assert '2001:db8::1' in result['ip_addresses']

    def test_san_with_mixed_types(self) -> None:
        """Test SAN conversion with multiple types."""
        san = x509.SubjectAlternativeName(
            [
                x509.DNSName('example.com'),
                x509.RFC822Name('test@example.com'),
                x509.IPAddress(ipaddress.IPv4Address('192.168.1.1')),
            ]
        )

        result = JSONCertRequestConverter._san_value_to_json(san)

        assert 'dns_names' in result
        assert 'rfc822_names' in result
        assert 'ip_addresses' in result


    def test_san_with_other_name_round_trips(self) -> None:
        """OtherName is encoded as <oid>:<hex> and parsed back, not dropped."""
        other = x509.OtherName(x509.ObjectIdentifier('1.3.6.1.4.1.99999.1'), b'\x0c\x03abc')
        san = x509.SubjectAlternativeName([x509.DNSName('example.com'), other])

        result = JSONCertRequestConverter._san_value_to_json(san)
        names = JSONCertRequestConverter._general_name_from_json({'other_names': result['other_names']})

        assert result['other_names'] == ['1.3.6.1.4.1.99999.1:0C03616263']
        assert names == [other]

    def test_malformed_other_name_is_rejected(self) -> None:
        """A value without the <oid>:<hex> shape fails instead of disappearing."""
        with pytest.raises(ValueError, match='expected'):
            JSONCertRequestConverter._general_name_from_json({'other_names': ['not-an-other-name']})


class TestJSONCertRequestConverterKUValueToJson:
    """Test _ku_value_to_json method."""

    def test_ku_digital_signature(self) -> None:
        """Test KeyUsage with digital_signature."""
        ku = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )

        result = JSONCertRequestConverter._ku_value_to_json(ku)

        assert result['digital_signature'] is True
        assert 'content_commitment' not in result

    def test_ku_key_agreement_with_encipher_only(self) -> None:
        """Test KeyUsage with key_agreement and encipher_only."""
        ku = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=True,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=True,
            decipher_only=False,
        )

        result = JSONCertRequestConverter._ku_value_to_json(ku)

        assert result['key_agreement'] is True
        assert result['encipher_only'] is True

    def test_ku_key_agreement_with_decipher_only(self) -> None:
        """Test KeyUsage with key_agreement and decipher_only."""
        ku = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=True,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=True,
        )

        result = JSONCertRequestConverter._ku_value_to_json(ku)

        assert result['key_agreement'] is True
        assert result['decipher_only'] is True

    def test_ku_all_flags(self) -> None:
        """Test KeyUsage with all flags enabled."""
        ku = x509.KeyUsage(
            digital_signature=True,
            content_commitment=True,
            key_encipherment=True,
            data_encipherment=True,
            key_agreement=True,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=True,
            decipher_only=True,
        )

        result = JSONCertRequestConverter._ku_value_to_json(ku)

        assert result['digital_signature'] is True
        assert result['content_commitment'] is True
        assert result['key_encipherment'] is True
        assert result['data_encipherment'] is True
        assert result['key_agreement'] is True
        assert result['key_cert_sign'] is True
        assert result['crl_sign'] is True


class TestJSONCertRequestConverterToJson:
    """Test to_json method."""

    def test_to_json_with_none_raises_error(self) -> None:
        """Test that to_json raises ValueError when CSR is None."""
        with pytest.raises(ValueError, match='CSR is None'):
            JSONCertRequestConverter.to_json(None)

    def test_to_json_basic_csr(self, basic_csr: x509.CertificateSigningRequest) -> None:
        """Test to_json with a basic CSR."""
        result = JSONCertRequestConverter.to_json(basic_csr)

        assert result['type'] == 'cert_request'
        assert 'subj' in result
        assert 'ext' in result
        assert NameOID.COMMON_NAME.dotted_string in result['subj']

    def test_to_json_csr_with_san(self, private_key: rsa.RSAPrivateKey) -> None:
        """Test to_json with CSR containing SAN extension."""
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com')])

        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName('example.com')]),
                critical=False,
            )
            .sign(private_key, hashes.SHA256())
        )

        result = JSONCertRequestConverter.to_json(csr)

        assert 'san' in result['ext']
        assert 'dns_names' in result['ext']['san']

    def test_to_json_csr_with_key_usage(self, private_key: rsa.RSAPrivateKey) -> None:
        """Test to_json with CSR containing KeyUsage extension."""
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com')])

        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(private_key, hashes.SHA256())
        )

        result = JSONCertRequestConverter.to_json(csr)

        assert 'key_usage' in result['ext']
        assert result['ext']['key_usage']['digital_signature'] is True
        assert result['ext']['key_usage']['critical'] is True

    def test_to_json_csr_with_extended_key_usage(self, private_key: rsa.RSAPrivateKey) -> None:
        """Test to_json with CSR containing ExtendedKeyUsage extension."""
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com')])

        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(
                x509.ExtendedKeyUsage(
                    [
                        x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
                    ]
                ),
                critical=False,
            )
            .sign(private_key, hashes.SHA256())
        )

        result = JSONCertRequestConverter.to_json(csr)

        assert 'extended_key_usage' in result['ext']
        assert 'server_auth' in result['ext']['extended_key_usage']['usages']
        assert 'client_auth' in result['ext']['extended_key_usage']['usages']

    def test_to_json_csr_with_basic_constraints_ca_true(self, private_key: rsa.RSAPrivateKey) -> None:
        """Test to_json with a CSR containing BasicConstraints ca=True preserves the value."""
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com')])

        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(subject)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .sign(private_key, hashes.SHA256())
        )

        result = JSONCertRequestConverter.to_json(csr)

        assert 'basic_constraints' in result['ext']
        assert result['ext']['basic_constraints']['ca'] is True
        assert result['ext']['basic_constraints']['critical'] is True

    def test_to_json_with_certificate_builder(self, private_key: rsa.RSAPrivateKey) -> None:
        """Test to_json with CertificateBuilder instead of CSR."""
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.example.com')])

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.datetime.now(datetime.UTC))
            .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        )

        result = JSONCertRequestConverter.to_json(builder)

        assert result['type'] == 'cert_request'
        assert 'subj' in result


class TestJSONCertRequestConverterValidityPeriodFromJson:
    """Test validity_period_from_json method."""

    def test_validity_with_duration(self) -> None:
        """Test parsing validity with duration in seconds."""
        validity = {'duration': 86400}  # 1 day

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        assert result == datetime.timedelta(days=1)

    def test_validity_with_timedelta_duration(self) -> None:
        """A profile model stores duration as a timedelta, not as seconds."""
        validity = {'duration': datetime.timedelta(days=30)}

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        assert result == datetime.timedelta(days=30)

    def test_validity_with_days(self) -> None:
        """Test parsing validity with days."""
        validity = {'days': 30}

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        assert result == datetime.timedelta(days=30)

    def test_validity_with_hours(self) -> None:
        """Test parsing validity with hours."""
        validity = {'hours': 24}

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        assert result == datetime.timedelta(hours=24)

    def test_validity_with_minutes(self) -> None:
        """Test parsing validity with minutes."""
        validity = {'minutes': 60}

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        assert result == datetime.timedelta(minutes=60)

    def test_validity_with_seconds(self) -> None:
        """Test parsing validity with seconds."""
        validity = {'seconds': 3600}

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        assert result == datetime.timedelta(seconds=3600)

    def test_validity_with_mixed_units(self) -> None:
        """Test parsing validity with multiple units."""
        validity = {'days': 1, 'hours': 2, 'minutes': 30, 'seconds': 45}

        result = JSONCertRequestConverter.validity_period_from_json(validity)

        expected = datetime.timedelta(days=1, hours=2, minutes=30, seconds=45)
        assert result == expected

    def test_validity_zero_raises_error(self) -> None:
        """Test that zero validity raises ValueError."""
        validity = {'days': 0}

        with pytest.raises(ValueError, match='Validity period must be specified'):
            JSONCertRequestConverter.validity_period_from_json(validity)


class TestJSONCertRequestConverterFromJson:
    """Test from_json method."""

    def test_from_json_basic(self) -> None:
        """Test from_json with basic subject."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'test.example.com'},
            'extensions': {},
            'validity': {'days': 30},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        assert isinstance(builder, x509.CertificateBuilder)

    def test_from_json_with_san(self) -> None:
        """Test from_json with SAN extension."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'test.example.com'},
            'extensions': {
                'subject_alternative_name': {
                    'dns_names': ['example.com', 'www.example.com'],
                    'critical': False,
                }
            },
            'validity': {'days': 30},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        assert isinstance(builder, x509.CertificateBuilder)

    def test_from_json_with_key_usage(self) -> None:
        """Test from_json with KeyUsage extension."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'test.example.com'},
            'extensions': {
                'key_usage': {
                    'digital_signature': True,
                    'key_encipherment': True,
                    'critical': True,
                }
            },
            'validity': {'days': 30},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        assert isinstance(builder, x509.CertificateBuilder)

    def test_from_json_with_extended_key_usage(self) -> None:
        """Test from_json with ExtendedKeyUsage extension."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'test.example.com'},
            'extensions': {
                'extended_key_usage': {
                    'usages': ['server_auth', 'client_auth'],
                    'critical': False,
                }
            },
            'validity': {'days': 30},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        assert isinstance(builder, x509.CertificateBuilder)

    @pytest.mark.parametrize('usage', ['clientAuth', 'client_auth', 'CLIENT_AUTH', '1.3.6.1.5.5.7.3.2'])
    def test_from_json_extended_key_usage_name_variants(self, usage: str) -> None:
        """EKU accepts snake_case, RFC 5280 camelCase and dotted-string OIDs."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'tech'},
            'extensions': {'extended_key_usage': {'usages': [usage]}},
            'validity': {'hours': 8},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        eku = next(e.value for e in builder._extensions if isinstance(e.value, x509.ExtendedKeyUsage))  # noqa: SLF001
        assert list(eku) == [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]

    def test_from_json_extended_key_usage_unknown_raises_clear_error(self) -> None:
        """An unknown EKU name raises a descriptive error instead of an ASN.1 parse error."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'tech'},
            'extensions': {'extended_key_usage': {'usages': ['notAUsage']}},
            'validity': {'hours': 8},
        }

        with pytest.raises(ValueError, match="Unknown extended key usage: 'notAUsage'"):
            JSONCertRequestConverter.from_json(json_data)

    def test_service_technician_profile_resolves_san_uris(self) -> None:
        """Profile SAN ``uris.value`` is flattened to a list of resolved strings and the cert can be signed."""
        profile = {
            'type': 'cert_profile',
            'subj': {'common_name': {'required': True, 'mutable': True}},
            'ext': {
                'basic_constraints': {'ca': False, 'critical': True},
                'extended_key_usage': {'usages': {'value': ['clientAuth']}},
                'subject_alternative_name': {
                    'uris': {'value': ['urn:device:uuid:{{ device.rfc_4122_uuid }}']},
                },
            },
            'validity': {'hours': 8},
        }
        uuid = '0b3c6d4e-1111-4222-8333-444455556666'
        request = {'type': 'cert_request', 'subject': {'common_name': 'tech'}, 'validity': {'hours': 8}}

        applied = JSONProfileVerifier(profile).apply_profile_to_request(request)
        resolved = TemplateVariableResolver._resolve_recursively(  # noqa: SLF001
            applied, {'device.rfc_4122_uuid': uuid}
        )

        assert resolved['extensions']['subject_alternative_name']['uris'] == [f'urn:device:uuid:{uuid}']

        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            JSONCertRequestConverter.from_json(resolved)
            .issuer_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, 'ca')]))
            .serial_number(1)
            .public_key(key.public_key())
            .sign(key, hashes.SHA256())
        )
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert san.get_values_for_type(x509.UniformResourceIdentifier) == [f'urn:device:uuid:{uuid}']

    def test_from_json_with_basic_constraints_ca_true(self) -> None:
        """Test from_json with ca=True in BasicConstraints passes it through to the builder."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'test.example.com'},
            'extensions': {
                'basic_constraints': {
                    'ca': True,
                    'critical': True,
                }
            },
            'validity': {'days': 30},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        assert isinstance(builder, x509.CertificateBuilder)
        ext = builder._extensions  # noqa: SLF001
        bc_ext = next(e for e in ext if isinstance(e.value, x509.BasicConstraints))
        assert bc_ext.value.ca is True
        assert bc_ext.critical is True

    def test_from_json_with_crl_distribution_points(self) -> None:
        """Test from_json with CRL Distribution Points."""
        json_data = {
            'type': 'cert_request',
            'subject': {'common_name': 'test.example.com'},
            'extensions': {
                'crl_distribution_points': {
                    'uris': ['http://crl.example.com/ca.crl'],
                    'critical': False,
                }
            },
            'validity': {'days': 30},
        }

        builder = JSONCertRequestConverter.from_json(json_data)

        assert isinstance(builder, x509.CertificateBuilder)


class TestJSONCertRequestCommandExtractor:
    """Test JSONCertRequestCommandExtractor methods."""

    def test_sample_request_to_openssl_subj_basic(self) -> None:
        """Test converting subject to OpenSSL format."""
        sample_req = {
            'subject': {
                'common_name': 'test.example.com',
                'organization': 'Test Org',
                'country': 'US',
            }
        }

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_subj(sample_req)

        assert '/commonName=test.example.com' in result
        assert '/organization=Test Org' in result
        assert '/country=US' in result

    def test_sample_request_to_openssl_subj_empty(self) -> None:
        """Test converting empty subject to OpenSSL format."""
        sample_req = {'subject': {}}

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_subj(sample_req)

        assert result == '/'

    def test_sample_request_to_openssl_cmp_sans(self) -> None:
        """Test converting SANs to OpenSSL CMP format."""
        sample_req = {
            'extensions': {
                'subject_alternative_name': {
                    'dns_names': ['example.com', 'www.example.com'],
                    'uris': ['https://example.com'],
                    'critical': False,
                }
            }
        }

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_cmp_sans(sample_req)

        assert 'example.com' in result
        assert 'www.example.com' in result
        assert 'https://example.com' in result

    def test_sample_request_to_openssl_cmp_sans_critical(self) -> None:
        """Test converting critical SANs to OpenSSL CMP format."""
        sample_req = {
            'extensions': {
                'subject_alternative_name': {
                    'dns_names': ['example.com'],
                    'critical': True,
                }
            }
        }

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_cmp_sans(sample_req)

        assert result.startswith('critical,')

    def test_sample_request_to_openssl_req_sans(self) -> None:
        """Test converting SANs to OpenSSL req format."""
        sample_req = {
            'extensions': {
                'subject_alternative_name': {
                    'dns_names': ['example.com', 'www.example.com'],
                    'uris': ['https://example.com'],
                    'ip_addresses': ['192.168.1.1'],
                    'critical': False,
                }
            }
        }

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_req_sans(sample_req)

        assert 'DNS:example.com' in result
        assert 'DNS:www.example.com' in result
        assert 'URI:https://example.com' in result
        assert 'IP:192.168.1.1' in result

    def test_sample_request_to_openssl_req_sans_critical(self) -> None:
        """Test converting critical SANs to OpenSSL req format."""
        sample_req = {
            'extensions': {
                'subject_alternative_name': {
                    'dns_names': ['example.com'],
                    'critical': True,
                }
            }
        }

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_req_sans(sample_req)

        assert result.startswith('critical,')

    def test_sample_request_to_openssl_days(self) -> None:
        """Test extracting validity days."""
        sample_req = {'validity': {'days': 365}}

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_days(sample_req)

        assert result == 365

    def test_sample_request_to_openssl_days_from_duration(self) -> None:
        """Test extracting validity days from duration."""
        sample_req = {
            'validity': {'duration': 86400 * 30}  # 30 days
        }

        result = JSONCertRequestCommandExtractor.sample_request_to_openssl_days(sample_req)

        assert result == 30
