# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Poll the demo provider and relay access observations to Trustpoint."""

# ruff: noqa: INP001 - Executed directly as a standalone container entry point.

import json
import logging
import os
import re
import ssl
import time
from datetime import UTC, datetime
from http import HTTPStatus
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

logger = logging.getLogger(__name__)


def request(
    url: str,
    peer: tuple[str, ssl.SSLContext],
    payload: dict[str, object] | None = None,
) -> tuple[int, dict[str, object]]:
    """Make a bounded HTTPS request without following redirects."""
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname:
        msg = 'Lifecycle URLs must use HTTPS.'
        raise ValueError(msg)
    authorization, context = peer
    connection = HTTPSConnection(parsed.hostname, parsed.port, context=context, timeout=5)
    try:
        headers = {'Authorization': authorization, 'Accept': 'application/json'}
        body = None
        if payload is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(payload)
        connection.request('GET' if body is None else 'POST', parsed.path, body, headers)
        response = connection.getresponse()
        data = {} if response.status == HTTPStatus.NO_CONTENT else json.loads(response.read(2_000_000))
        if not isinstance(data, dict):
            msg = 'Expected a JSON object.'
            raise TypeError(msg)
        return response.status, data
    finally:
        connection.close()


def read_user(issuer: str, subject: str, peer: tuple[str, ssl.SSLContext]) -> dict[str, object]:
    """Read Rauthy's account status and built-in groups for an OIDC subject."""
    if not re.fullmatch(r'[A-Za-z0-9]{24}', subject):
        msg = 'Unexpected Rauthy subject format.'
        raise ValueError(msg)
    status, data = request(f'{issuer}users/{subject}', peer)
    if status == HTTPStatus.NOT_FOUND and data.get('error') == 'NotFound':
        return {'active': False}
    if status != HTTPStatus.OK or data.get('id') != subject or not isinstance(data.get('enabled'), bool):
        msg = 'Unexpected Rauthy user response.'
        raise ValueError(msg)
    return {'active': data['enabled'], 'groups': data.get('groups', [])}


def reconcile(
    issuer: str,
    url: str,
    rauthy_peer: tuple[str, ssl.SSLContext],
    trustpoint_peer: tuple[str, ssl.SSLContext],
) -> None:
    """Send fresh observations for linked active subjects of the configured demo provider."""
    failures = 0
    page_url = url
    previous_cursor = None
    while page_url:
        status, data = request(page_url, trustpoint_peer)
        subjects = data.get('subjects')
        if status != HTTPStatus.OK or data.get('issuer') != issuer or not isinstance(subjects, list):
            msg = 'Unexpected Trustpoint lifecycle response.'
            raise ValueError(msg)
        for subject in subjects:
            try:
                observed_at = datetime.now(UTC).isoformat()
                access = read_user(issuer, subject, rauthy_peer)
                status, _ = request(
                    url,
                    trustpoint_peer,
                    {
                        'issuer': issuer,
                        'sub': subject,
                        'observed_at': observed_at,
                        **access,
                    },
                )
                if status != HTTPStatus.NO_CONTENT:
                    failures += 1
            except (OSError, ValueError, HTTPException, TypeError):
                failures += 1
        cursor = data.get('next_after')
        if cursor is None:
            break
        if not isinstance(cursor, str) or not cursor or cursor == previous_cursor:
            msg = 'Invalid Trustpoint lifecycle continuation cursor.'
            raise ValueError(msg)
        parsed = urlsplit(url)
        query = dict(parse_qsl(parsed.query))
        query['after'] = cursor
        page_url = urlunsplit(parsed._replace(query=urlencode(query)))
        previous_cursor = cursor
    if failures:
        logger.warning('Could not reconcile %d active Trustpoint subject(s).', failures)


def main() -> None:
    """Run the demo connector once a minute with dedicated credentials."""
    issuer = os.environ['RAUTHY_ISSUER']
    url = os.environ['TRUSTPOINT_LIFECYCLE_URL']
    rauthy_auth = 'API-Key ' + Path('/run/secrets/rauthy_users_api_key').read_text(encoding='utf-8').strip()
    trustpoint_auth = 'Bearer ' + Path('/run/secrets/oidc_lifecycle_token').read_text(encoding='utf-8').strip()
    rauthy_tls = ssl.create_default_context(cafile='/run/secrets/rauthy_demo_ca')
    trustpoint_tls = ssl.create_default_context(cafile='/run/secrets/trustpoint_demo_ca')
    while True:
        try:
            reconcile(issuer, url, (rauthy_auth, rauthy_tls), (trustpoint_auth, trustpoint_tls))
        except (OSError, TypeError, ValueError, HTTPException):
            logger.warning('Could not read the Trustpoint lifecycle subject list.')
        time.sleep(60)


if __name__ == '__main__':
    main()
