# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Generate Trustpoint's Margo PR3 Application Package and Compose Component."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import tarfile
import tomllib
from hashlib import sha256
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_TYPE = 'application/vnd.oci.image.manifest.v1+json'
COMPONENT = 'trustpoint'
DATABASE_FILE = '/run/secrets/database_password'
PARAMETERS = {
    'httpsPort': ('TP_HTTPS_PORT', 'HTTPS host port', 8443, 'port'),
    'tlsDnsNames': ('TP_TLS_DNS_NAMES', 'TLS DNS names (comma-separated)', 'localhost', 'text'),
    'tlsIpv4Addresses': ('TP_TLS_IPV4_ADDRESSES', 'TLS IPv4 addresses (comma-separated)', None, 'optionalText'),
    'tlsIpv6Addresses': ('TP_TLS_IPV6_ADDRESSES', 'TLS IPv6 addresses (comma-separated)', None, 'optionalText'),
    'adminUsername': ('TP_ADMIN_USERNAME', 'Initial administrator username', 'admin', 'text'),
    'secretDirectory': ('TP_MARGO_SECRET_DIR', 'Device secret directory (absolute path)', None, 'path'),
    'storageName': ('TP_MARGO_STORAGE_NAME', 'Device storage name prefix', None, 'storageName'),
}


def compose_file(namespace: str, digests: dict[str, str]) -> bytes:
    """Adapt the base Compose deployment for a device-managed project."""
    compose = yaml.safe_load((ROOT / 'docker-compose.yml').read_bytes())
    compose.pop('networks')
    app = compose['services']['trustpoint']
    postgres = compose['services']['postgres']
    for name, service in compose['services'].items():
        del service['build'], service['container_name'], service['ports']
        image = 'trustpoint' if name == 'trustpoint' else 'trustpoint-postgres'
        service['image'] = f'{namespace}/{image}@{digests[name]}'
    del app['env_file'], app['extra_hosts']
    for source in app['secrets']:
        source['target'] = f'/run/secrets/{source["source"]}'
    app['depends_on'] = {'postgres': {'condition': 'service_healthy'}}
    del app['environment']['DATABASE_PASSWORD'], postgres['environment']['POSTGRES_PASSWORD']
    app['environment'].update(
        {
            'TRUSTPOINT_PHASE': 'auto',
            'DATABASE_HOST': 'postgres',
            'DATABASE_PORT': '5432',
            'DATABASE_PASSWORD_FILE': DATABASE_FILE,
            'DJANGO_SECRET_KEY_FILE': '/run/secrets/django_secret_key',
            'TRUSTPOINT_SOFTWARE_KEK_FILE': '/run/secrets/trustpoint_software_kek',
            'TP_AUTO_SETUP': 'true',
            'TP_INJECT_DEMO_DATA': 'false',
            'TP_ADMIN_PASSWORD_FILE': '/run/secrets/admin_password',
        }
    )
    for pointer, _, default, _ in PARAMETERS.values():
        if pointer not in {'TP_MARGO_SECRET_DIR', 'TP_MARGO_STORAGE_NAME'}:
            app['environment'][pointer] = f'${{{pointer}:-{default if default is not None else ""}}}'
    app['ports'] = [f'{app["environment"]["TP_HTTPS_PORT"]}:443']
    app['secrets'].extend(['database_password', 'admin_password'])
    postgres['secrets'] = ['database_password']
    postgres['environment']['POSTGRES_PASSWORD_FILE'] = DATABASE_FILE
    compose['secrets'] = {
        name: {'file': f'${{TP_MARGO_SECRET_DIR:?Set the device secret directory}}/{name}'}
        for name in ('trustpoint_software_kek', 'django_secret_key', 'database_password', 'admin_password')
    }
    compose['volumes'] = {
        name: {'external': True, 'name': f'${{TP_MARGO_STORAGE_NAME:?Set the device storage name}}_{name}'}
        for name in compose['volumes']
    }
    return yaml.safe_dump(compose, sort_keys=False).encode()


def application_description(project: dict[str, Any], namespace: str) -> bytes:
    """Describe the Compose component and the public deployment parameters."""
    version = project['version']
    parameters = {}
    settings = []
    for name, (pointer, label, default, schema) in PARAMETERS.items():
        parameter: dict[str, Any] = {'targets': [{'pointer': pointer, 'components': [COMPONENT]}]}
        if default is not None:
            parameter['value'] = default
        parameters[name] = parameter
        settings.append({'parameter': name, 'name': label, 'schema': schema, 'immutable': name != 'httpsPort'})
    description = {
        'apiVersion': 'v1',
        'id': project['name'],
        'metadata': {
            'name': 'Trustpoint',
            'description': project['description'],
            'version': version,
            'catalog': {'organization': [{'name': author['name']} for author in project['authors']]},
        },
        'deploymentProfiles': [
            {
                'type': 'compose',
                'id': 'trustpoint-compose',
                'components': [
                    {
                        'name': COMPONENT,
                        'properties': {
                            'repository': f'oci://{namespace}/trustpoint-margo-compose',
                            'revision': version,
                        },
                    }
                ],
            }
        ],
        'parameters': parameters,
        'configuration': {
            'sections': [{'name': 'Trustpoint deployment', 'settings': settings}],
            'schema': [
                {'name': 'port', 'dataType': 'integer', 'minValue': 1, 'maxValue': 65535},
                {'name': 'text', 'dataType': 'string', 'minLength': 1},
                {'name': 'optionalText', 'dataType': 'string', 'allowEmpty': True},
                {'name': 'path', 'dataType': 'string', 'regexMatch': '^/.+'},
                {'name': 'storageName', 'dataType': 'string', 'regexMatch': '^[a-z0-9][a-z0-9-]*$'},
            ],
        },
    }
    return yaml.safe_dump(description, sort_keys=False).encode()


def write_archive(path: Path, compose: bytes) -> None:
    """Write a reproducible Compose Archive with no host files or credentials."""
    with (
        path.open('wb') as stream,
        gzip.GzipFile(filename='', mode='wb', fileobj=stream, mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode='w') as archive,
    ):
        directory = tarfile.TarInfo(COMPONENT)
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        archive.addfile(directory)
        member = tarfile.TarInfo(f'{COMPONENT}/compose.yaml')
        member.size = len(compose)
        archive.addfile(member, io.BytesIO(compose))


def write_blob(layout: Path, media_type: str, content: bytes) -> dict[str, Any]:
    """Store an OCI blob and return its descriptor."""
    digest = sha256(content).hexdigest()
    (layout / 'blobs' / 'sha256' / digest).write_bytes(content)
    return {'mediaType': media_type, 'digest': f'sha256:{digest}', 'size': len(content)}


def write_layout(layout: Path, version: str, artifact_type: str, layer: dict[str, Any]) -> None:
    """Write an ORAS-compatible OCI image layout with one release tag."""
    config = write_blob(layout, 'application/vnd.oci.empty.v1+json', b'{}')
    config['data'] = 'e30='
    manifest = {
        'schemaVersion': 2,
        'mediaType': MANIFEST_TYPE,
        'artifactType': artifact_type,
        'config': config,
        'layers': [layer],
    }
    ref = write_blob(layout, MANIFEST_TYPE, json.dumps(manifest).encode())
    ref['annotations'] = {'org.opencontainers.image.ref.name': version}
    (layout / 'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}\n', encoding='utf-8')
    (layout / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'manifests': [ref]}) + '\n', encoding='utf-8')


def package(output: Path, namespace: str, digests: dict[str, str]) -> None:
    """Build the archive, descriptor and both OCI layouts from the repository."""
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']
    version = project['version']
    if not re.fullmatch(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', version):
        msg = 'Margo packaging requires a stable Trustpoint SemVer release.'
        raise ValueError(msg)
    if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+', namespace):
        msg = 'Supply a lower-case OCI registry namespace without an oci:// prefix.'
        raise ValueError(msg)
    if not all(re.fullmatch(r'sha256:[a-f0-9]{64}', digest) for digest in digests.values()):
        msg = 'Both container images require a published sha256 digest.'
        raise ValueError(msg)
    app = output / 'application'
    component = output / 'component'
    for layout in (app, component):
        (layout / 'blobs' / 'sha256').mkdir(parents=True)
    description = application_description(project, namespace)
    (output / 'margo.yaml').write_bytes(description)
    archive = output / f'trustpoint-{version}-compose.tar.gz'
    write_archive(archive, compose_file(namespace, digests))
    app_layer = write_blob(app, 'application/vnd.margo.app.description.v1+yaml', description)
    app_layer['annotations'] = {'org.opencontainers.image.title': 'margo.yaml'}
    write_layout(app, version, 'application/vnd.margo.app.v1+json', app_layer)
    component_layer = write_blob(
        component, 'application/vnd.org.margo.component.compose.tar+gzip', archive.read_bytes()
    )
    component_layer['annotations'] = {
        'org.margo.component.type': 'compose',
        'org.margo.component.version': version,
        'org.opencontainers.image.title': archive.name,
        'org.opencontainers.image.version': version,
        'org.opencontainers.image.authors': ', '.join(author['name'] for author in project['authors']),
        'org.opencontainers.image.description': project['description'],
    }
    write_layout(component, version, 'application/vnd.org.margo.component.compose+json', component_layer)


def main() -> None:
    """Generate a package for the two published release image digests."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--namespace', required=True, help='OCI registry namespace (e.g. ghcr.io/trustpoint-project)')
    parser.add_argument('--trustpoint-digest', required=True)
    parser.add_argument('--postgres-digest', required=True)
    parser.add_argument('--output', type=Path, required=True, help='New directory for package files and OCI layouts')
    args = parser.parse_args()
    package(args.output, args.namespace, {'trustpoint': args.trustpoint_digest, 'postgres': args.postgres_digest})


if __name__ == '__main__':
    main()
