# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Check Trustpoint's generated PR3 artifacts without a live registry."""

# ruff: noqa: INP001, S603 - standalone tests invoke the repository generator and the Compose CLI.

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tomllib
from hashlib import sha256
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
NAMESPACE = 'ghcr.io/trustpoint-project'
APP_DIGEST = 'sha256:' + 'a' * 64
DB_DIGEST = 'sha256:' + 'b' * 64
ARCHIVE_FILE_MODE = 0o644
OCI_MANIFEST_VERSION = 2
HTTPS_PORT = 443


@pytest.fixture
def package(tmp_path: Path) -> tuple[Path, str, str, str]:
    """Use the release output in CI or generate a package with test digests."""
    if output := os.getenv('MARGO_OUTPUT'):
        return (
            Path(output),
            os.environ['MARGO_NAMESPACE'],
            os.environ['TRUSTPOINT_DIGEST'],
            os.environ['POSTGRES_DIGEST'],
        )
    subprocess.run(
        [
            sys.executable,
            str(ROOT / 'docker/margo/package.py'),
            '--output',
            str(tmp_path),
            '--namespace',
            NAMESPACE,
            '--trustpoint-digest',
            APP_DIGEST,
            '--postgres-digest',
            DB_DIGEST,
        ],
        check=True,
    )
    return tmp_path, NAMESPACE, APP_DIGEST, DB_DIGEST


def test_archive_and_description(package: tuple[Path, str, str, str], tmp_path: Path) -> None:
    """Check the application reference and archive contents."""
    output, namespace, _, _ = package
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']
    app = yaml.safe_load((output / 'margo.yaml').read_bytes())
    (profile,) = app['deploymentProfiles']
    (component,) = profile['components']
    assert app['apiVersion'] == 'v1'
    assert app['metadata']['version'] == version
    assert profile['type'] == 'compose'
    assert component['properties'] == {
        'repository': f'oci://{namespace}/trustpoint-margo-compose',
        'revision': version,
    }
    filename = f'trustpoint-{version}-compose.tar.gz'
    with tarfile.open(output / filename) as archive:
        directory, compose = archive.getmembers()
        assert directory.isdir()
        assert directory.name == component['name']
        assert compose.isfile()
        assert compose.name == 'trustpoint/compose.yaml'
        assert compose.mode == ARCHIVE_FILE_MODE
        archive.extractall(tmp_path, filter='data')
    compose_text = (tmp_path / compose.name).read_text()
    spec = yaml.safe_load(compose_text)
    base = yaml.safe_load((ROOT / 'docker-compose.yml').read_bytes())
    assert spec['volumes'].keys() == base['volumes'].keys()
    for name, volume in spec['volumes'].items():
        assert volume == {'external': True, 'name': f'${{TP_MARGO_STORAGE_NAME:?Set the device storage name}}_{name}'}
    for name in ('trustpoint', 'postgres'):
        service = spec['services'][name]
        assert {'build', 'container_name', 'env_file'}.isdisjoint(service)
        assert service['healthcheck'] == base['services'][name]['healthcheck']
        assert service['security_opt'] == base['services'][name]['security_opt']
    assert 'networks' not in spec
    assert 'ports' not in spec['services']['postgres']
    for parameter in app['parameters'].values():
        (target,) = parameter['targets']
        assert target['components'] == [component['name']]
        assert '${' + target['pointer'] + ':' in compose_text


def test_oci_metadata(package: tuple[Path, str, str, str]) -> None:
    """Check the manifest and layer metadata against the actual artifact files."""
    output, _, _, _ = package
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']
    for layout, artifact_type, media_type, title in (
        (
            'application',
            'application/vnd.margo.app.v1+json',
            'application/vnd.margo.app.description.v1+yaml',
            'margo.yaml',
        ),
        (
            'component',
            'application/vnd.org.margo.component.compose+json',
            'application/vnd.org.margo.component.compose.tar+gzip',
            f'trustpoint-{version}-compose.tar.gz',
        ),
    ):
        index = json.loads((output / layout / 'index.json').read_bytes())
        (ref,) = index['manifests']
        blob_dir = output / layout / 'blobs' / 'sha256'
        assert ref['annotations']['org.opencontainers.image.ref.name'] == version
        manifest = json.loads(read_blob(blob_dir, ref))
        assert manifest['mediaType'] == 'application/vnd.oci.image.manifest.v1+json'
        assert manifest['schemaVersion'] == OCI_MANIFEST_VERSION
        assert manifest['artifactType'] == artifact_type
        assert manifest['config']['mediaType'] == 'application/vnd.oci.empty.v1+json'
        assert read_blob(blob_dir, manifest['config']) == b'{}'
        (layer,) = manifest['layers']
        assert layer['mediaType'] == media_type
        assert read_blob(blob_dir, layer) == (output / title).read_bytes()
        assert layer['annotations']['org.opencontainers.image.title'] == title
        if layout == 'component':
            assert layer['annotations']['org.margo.component.type'] == 'compose'
            assert layer['annotations']['org.margo.component.version'] == version
            assert layer['annotations']['org.opencontainers.image.version'] == version


def read_blob(directory: Path, descriptor: dict) -> bytes:
    """Read an OCI blob and check its digest and size."""
    algorithm, digest = descriptor['digest'].split(':')
    content = (directory / digest).read_bytes()
    assert algorithm == 'sha256'
    assert sha256(content).hexdigest() == digest
    assert len(content) == descriptor['size']
    return content


def test_compose_parameters(package: tuple[Path, str, str, str], tmp_path: Path) -> None:
    """Apply WFM-style parameter values using the Compose CLI."""
    output, namespace, app_digest, db_digest = package
    docker = shutil.which('docker')
    if not docker or subprocess.run([docker, 'compose', 'version'], check=False).returncode:
        pytest.skip('Docker Compose CLI is unavailable')
    (archive_path,) = output.glob('*-compose.tar.gz')
    with tarfile.open(archive_path) as archive:
        archive.extractall(tmp_path, filter='data')
    cmd = [
        docker,
        'compose',
        '--env-file',
        os.devnull,
        '-p',
        'margo-validation',
        '-f',
        str(tmp_path / 'trustpoint/compose.yaml'),
        'config',
        '--format',
        'json',
    ]
    values = {
        'TP_MARGO_SECRET_DIR': str(tmp_path / 'device-secrets'),
        'TP_MARGO_STORAGE_NAME': 'margo-state',
        'TP_HTTPS_PORT': '9443',
        'TP_TLS_DNS_NAMES': 'edge.example.test',
        'TP_TLS_IPV4_ADDRESSES': '192.0.2.3',
        'TP_TLS_IPV6_ADDRESSES': '2001:db8::3',
        'TP_ADMIN_USERNAME': 'operator',
    }
    env = {**os.environ, **values}
    result = subprocess.run(cmd, check=True, capture_output=True, env=env)
    config = json.loads(result.stdout)
    app = config['services']['trustpoint']
    assert app['ports'][0]['published'] == values['TP_HTTPS_PORT']
    assert app['ports'][0]['target'] == HTTPS_PORT
    for name in values.keys() - {'TP_MARGO_SECRET_DIR', 'TP_MARGO_STORAGE_NAME'}:
        assert app['environment'][name] == values[name]
    assert config['secrets']['database_password']['file'] == str(tmp_path / 'device-secrets/database_password')
    for key, filename in {
        'DATABASE_PASSWORD_FILE': 'database_password',
        'TP_ADMIN_PASSWORD_FILE': 'admin_password',
    }.items():
        assert app['environment'][key] == f'/run/secrets/{filename}'
    assert app['image'] == f'{namespace}/trustpoint@{app_digest}'
    assert config['services']['postgres']['image'] == f'{namespace}/trustpoint-postgres@{db_digest}'
    assert config['networks']['default']['name'] == 'margo-validation_default'
    assert config['volumes']['postgres_data'] == {'name': 'margo-state_postgres_data', 'external': True}
    for variable in ('TP_MARGO_SECRET_DIR', 'TP_MARGO_STORAGE_NAME'):
        missing = subprocess.run(
            cmd, check=False, capture_output=True, env={k: v for k, v in env.items() if k != variable}
        )
        assert missing.returncode
        assert variable.encode() in missing.stderr


@pytest.mark.parametrize(
    ('remote_app', 'expected_output'),
    [
        ('missing', ['component', 'application']),
        ('same', ['component']),
        ('different', []),
        ('denied', []),
    ],
)
def test_publish_preflights_both_release_tags(tmp_path: Path, remote_app: str, expected_output: list[str]) -> None:
    """A missing tag can be created, while conflicts and access errors prevent all writes."""
    oras = tmp_path / 'oras'
    oras.write_text(
        """#!/bin/bash
case "$1" in
    resolve)
        target=${!#}
        if [[ "$2" == --oci-layout ]]; then
            echo "sha256:expected"
        elif [[ "$target" == */trustpoint-margo-compose:* || "$REMOTE_APP" == missing ]]; then
            echo "Error response from registry: failed to resolve digest: $target: not found" >&2
            exit 1
        else
            case "$REMOTE_APP" in
                same) echo "sha256:expected" ;;
                different) echo "sha256:different" ;;
                denied) echo "401 Unauthorized" >&2; exit 1 ;;
            esac
        fi
        ;;
    cp)
        source=${3##*/}
        echo "${source%:*}"
        ;;
esac
""",
        encoding='utf-8',
    )
    oras.chmod(0o700)
    bash = shutil.which('bash')
    assert bash
    result = subprocess.run(
        [bash, str(ROOT / 'docker/margo/publish.sh'), str(tmp_path), NAMESPACE, '1.0.4'],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, 'PATH': f'{tmp_path}{os.pathsep}{os.environ["PATH"]}', 'REMOTE_APP': remote_app},
    )
    assert (result.returncode == 0) is bool(expected_output), result.stderr
    assert [line for line in result.stdout.splitlines() if not line.startswith('Release tag ')] == expected_output
