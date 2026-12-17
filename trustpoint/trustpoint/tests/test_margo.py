# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Margo publication configuration and public endpoint tests."""

import base64

import pytest
from cryptography import x509
from django.core.exceptions import ImproperlyConfigured

from crypto.application.private_keys import generate_managed_signing_private_key
from crypto.domain.algorithms import EllipticCurveName
from crypto.domain.specs import EcKeySpec, MlDsaKeySpec, MlDsaVariant, RsaKeySpec
from pki.models.ca import CaModel
from pki.models.ca_rollover import CaRolloverModel, CaRolloverState, CaRolloverStrategyType
from pki.models.domain import DomainModel
from pki.util.x509 import CertificateGenerator
from trustpoint.margo_config import (
    DEFAULT_MARGO_REFRESH_HINT,
    parse_margo_domains,
    parse_margo_refresh_hint,
)

ORIGIN = 'https://trustpoint.example.com'
HOST = 'trustpoint.example.com'
ROOT = '/.well-known/margo'


def _create_root_ca(name, key_spec):
    private_key = generate_managed_signing_private_key(alias=name, key_spec=key_spec)
    certificate, _ = CertificateGenerator.create_root_ca(name, private_key=private_key)
    ca = CertificateGenerator.save_issuing_ca(certificate, [], private_key, unique_name=name)
    return ca, certificate


@pytest.fixture
def publications(settings):
    settings.DEVELOPMENT_ENV = True
    settings.DOCKER_CONTAINER = False
    settings.TRUSTPOINT_AUTO_CONFIGURE_LOCAL_SOFTWARE_BACKEND = True
    settings.TRUSTPOINT_IS_OPERATIONAL = True
    settings.TRUSTPOINT_PUBLIC_ORIGIN = ORIGIN
    settings.ALLOWED_HOSTS = [HOST, 'alternate.example.com']
    settings.TRUSTPOINT_MARGO_DEFAULT_DOMAIN = ''
    settings.TRUSTPOINT_MARGO_DOMAINS = parse_margo_domains('domain_abc, domain_xyz', '')
    entries = {}
    for name, key_spec in (
        ('domain_abc', RsaKeySpec(key_size=2048)),
        ('domain_xyz', EcKeySpec(curve=EllipticCurveName.SECP256R1)),
    ):
        ca, certificate = _create_root_ca(name, key_spec)
        domain = DomainModel.objects.create(unique_name=name, issuing_ca=ca)
        entries[name] = (domain, certificate)
    return entries


def test_discovery_is_domain_scoped_and_root_is_explicit(client, settings, publications):
    assert client.get(ROOT, secure=True, HTTP_HOST=HOST).status_code == 404
    for slug in publications:
        response = client.get(f'{ROOT}/{slug}', secure=True, HTTP_HOST=HOST)
        assert response.status_code == 200
        assert response.json() == {
            'trustDomain': slug,
            'trustBundleUri': f'{ORIGIN}{ROOT}/{slug}/bundle.json',
        }

    settings.TRUSTPOINT_MARGO_DEFAULT_DOMAIN = 'domain_xyz'
    response = client.get(ROOT, secure=True, HTTP_HOST=HOST)
    assert response.json()['trustDomain'] == 'domain_xyz'
    cached = client.get(ROOT, secure=True, HTTP_HOST=HOST, HTTP_IF_NONE_MATCH=response['ETag'])
    assert cached.status_code == 304
    assert cached.content == b''
    assert client.get(f'{ROOT}/unknown', secure=True, HTTP_HOST=HOST).status_code == 404
    assert client.post(ROOT, secure=True, HTTP_HOST=HOST).status_code == 405


def test_bundles_are_isolated_and_revalidate_by_etag(client, settings, publications):
    for slug, kty in (('domain_abc', 'RSA'), ('domain_xyz', 'EC')):
        _, certificate = publications[slug]
        response = client.get(f'{ROOT}/{slug}/bundle.json', secure=True, HTTP_HOST=HOST)
        assert response.status_code == 200
        assert response.json()['spiffe_sequence'] == 1
        assert response.json()['spiffe_refresh_hint'] == settings.TRUSTPOINT_MARGO_REFRESH_HINT
        [key] = response.json()['keys']
        assert key['use'] == 'x509-svid'
        assert key['kty'] == kty
        [encoded] = key['x5c']
        assert x509.load_der_x509_certificate(base64.b64decode(encoded)) == certificate
        assert 'kid' not in key

    url = f'{ROOT}/domain_abc/bundle.json'
    before = client.get(url, secure=True, HTTP_HOST=HOST)
    assert before.json()['spiffe_sequence'] == 1
    cached = client.get(url, secure=True, HTTP_HOST=HOST, HTTP_IF_NONE_MATCH=before['ETag'])
    assert cached.status_code == 304
    assert cached.content == b''

    settings.TRUSTPOINT_MARGO_REFRESH_HINT = 900
    changed = client.get(url, secure=True, HTTP_HOST=HOST, HTTP_IF_NONE_MATCH=before['ETag'])
    assert changed.status_code == 200
    assert changed.json()['spiffe_sequence'] == 2
    assert changed.json()['spiffe_refresh_hint'] == 900


def test_domain_names_publish_the_issuing_ca_root_and_follow_rollover(client, settings, domain_instance):
    domain = domain_instance['domain']
    root = domain_instance['cert']
    root_cn = root.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    issuing_key = generate_managed_signing_private_key(alias='margo-issuing-key', key_spec=RsaKeySpec(key_size=2048))
    issuer, _ = CertificateGenerator.create_issuing_ca(
        domain_instance['priv_key'], root_cn, 'Margo Issuer', private_key=issuing_key
    )
    issuing_ca = CertificateGenerator.save_issuing_ca(issuer, [root], issuing_key, unique_name='margo-issuer')
    domain.unique_name = 'factory.example'
    domain.issuing_ca = issuing_ca
    domain.save()
    settings.TRUSTPOINT_PUBLIC_ORIGIN = ORIGIN
    settings.ALLOWED_HOSTS = [HOST]
    settings.TRUSTPOINT_MARGO_DEFAULT_DOMAIN = 'factory.example'
    settings.TRUSTPOINT_MARGO_DOMAINS = parse_margo_domains('factory.example, other.example', 'factory.example')

    discovery = client.get(ROOT, secure=True, HTTP_HOST=HOST)
    assert discovery.json() == {
        'trustDomain': 'factory.example',
        'trustBundleUri': f'{ORIGIN}{ROOT}/factory.example/bundle.json',
    }
    url = f'{ROOT}/factory.example/bundle.json'
    response = client.get(url, secure=True, HTTP_HOST=HOST)
    assert response.json()['spiffe_sequence'] == 1
    [key] = response.json()['keys']
    assert x509.load_der_x509_certificate(base64.b64decode(key['x5c'][0])) == root

    next_root, _ = CertificateGenerator.create_root_ca('Margo Replacement Root')
    CaRolloverModel.objects.create(
        old_issuing_ca=issuing_ca,
        new_issuing_ca=CaModel.create_keyless_ca('margo-replacement', next_root),
        state=CaRolloverState.PREPARATION,
        strategy_type=CaRolloverStrategyType.IMPORT_CA,
    )
    response = client.get(url, secure=True, HTTP_HOST=HOST, HTTP_IF_NONE_MATCH=response['ETag'])
    assert response.status_code == 200
    assert response.json()['spiffe_sequence'] == 2
    assert {x509.load_der_x509_certificate(base64.b64decode(key['x5c'][0])) for key in response.json()['keys']} == {
        root,
        next_root,
    }

    issuing_ca.credential.certificatechainordermodel_set.all().delete()
    assert client.get(url, secure=True, HTTP_HOST=HOST).status_code == 404


def test_publication_requires_https_active_domain_and_configured_origin(client, settings, publications):
    url = f'{ROOT}/domain_abc'
    assert client.get(url, HTTP_HOST=HOST).status_code == 404
    assert client.get(url, secure=True, HTTP_HOST='alternate.example.com').status_code == 404
    assert client.get(url, HTTP_HOST=HOST, HTTP_X_FORWARDED_PROTO='https').status_code == 200

    domain, _ = publications['domain_abc']
    DomainModel.objects.filter(pk=domain.pk).update(is_active=False)
    assert client.get(url, secure=True, HTTP_HOST=HOST).status_code == 404
    assert client.get(f'{url}/bundle.json', secure=True, HTTP_HOST=HOST).status_code == 404
    settings.TRUSTPOINT_MARGO_DOMAINS = frozenset()
    assert client.get(f'{ROOT}/domain_xyz', secure=True, HTTP_HOST=HOST).status_code == 404


def test_mldsa_bundle_contains_the_standard_public_key(client, settings, publications):
    ca, certificate = _create_root_ca('margo-mldsa', MlDsaKeySpec(variant=MlDsaVariant.MLDSA65))
    DomainModel.objects.create(unique_name='factory.example', issuing_ca=ca)
    settings.TRUSTPOINT_MARGO_DOMAINS = parse_margo_domains('factory.example', '')
    response = client.get(f'{ROOT}/factory.example/bundle.json', secure=True, HTTP_HOST=HOST)
    assert response.status_code == 200
    [key] = response.json()['keys']
    assert key['kty'] == 'AKP'
    assert key['alg'] == 'ML-DSA-65'
    assert key['pub'] == base64.urlsafe_b64encode(certificate.public_key().public_bytes_raw()).decode().rstrip('=')
    assert 'priv' not in key


def test_configuration_accepts_domain_names_and_validates_default():
    raw = 'domain_abc, factory.example'
    assert parse_margo_domains(raw, 'domain_abc') == {'domain_abc', 'factory.example'}
    with pytest.raises(ImproperlyConfigured, match='TRUSTPOINT_MARGO_DEFAULT_DOMAIN'):
        parse_margo_domains(raw, 'unknown')
    with pytest.raises(ImproperlyConfigured, match='Duplicate domain'):
        parse_margo_domains('domain_abc,domain_abc', '')


def test_refresh_hint_configuration_defaults_and_validates():
    assert parse_margo_refresh_hint('') == DEFAULT_MARGO_REFRESH_HINT
    assert parse_margo_refresh_hint(' 900 ') == 900
    for raw in ('0', '-1', 'abc', '1.5'):
        with pytest.raises(ImproperlyConfigured, match='TRUSTPOINT_MARGO_REFRESH_HINT'):
            parse_margo_refresh_hint(raw)


@pytest.mark.parametrize('raw', ['{"domain_abc":{"trust_domain":"factory.example"}}', '{"domain_abc":{}}'])
def test_configuration_rejects_json_publications(raw):
    with pytest.raises(ImproperlyConfigured, match='comma-separated list'):
        parse_margo_domains(raw, '')
