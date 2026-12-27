# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared outbound HTTP client for configurable endpoints.

Used by workflow webhook steps and by audit event forwarding so both share one
TLS, redirect, size-limit and response-parsing behaviour.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, override

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.poolmanager import PoolManager
from urllib3.util.connection import create_connection

from util.validation import ValidationError as WebhookUrlError
from util.validation import validate_webhook_url

if TYPE_CHECKING:
    import socket

MAX_RESPONSE_BYTES = 1_000_000
READ_CHUNK_BYTES = 65_536


def _pinned_new_conn(connection: HTTPConnection, pinned_ip: str) -> socket.socket:
    """Connect to the checked IP without replacing the connection's original host."""
    try:
        return create_connection(
            (pinned_ip, connection.port),
            connection.timeout,
            source_address=connection.source_address,
            socket_options=connection.socket_options,
        )
    except TimeoutError as exc:
        msg = f'Connection to {connection.host} timed out. (connect timeout={connection.timeout})'
        raise ConnectTimeoutError(connection, msg) from exc
    except OSError as exc:
        msg = f'Failed to establish a new connection: {exc}'
        raise NewConnectionError(connection, msg) from exc


class _PinnedHTTPConnection(HTTPConnection):
    """Connect to the checked IP while keeping the original Host for HTTP."""

    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self._pinned_ip = pinned_ip

    def _new_conn(self) -> socket.socket:
        """Open the TCP socket to the validated address."""
        return _pinned_new_conn(self, self._pinned_ip)


class _PinnedHTTPSConnection(HTTPSConnection):
    """Connect to the checked IP while keeping the original host for TLS verification."""

    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self._pinned_ip = pinned_ip

    def _new_conn(self) -> socket.socket:
        """Open the TCP socket to the validated address."""
        return _pinned_new_conn(self, self._pinned_ip)


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedPoolManager(PoolManager):
    """Inject the validated IP into pools without changing urllib3's pool key."""

    def __init__(self, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._pinned_ip = pinned_ip
        self.pool_classes_by_scheme = {
            'http': _PinnedHTTPConnectionPool,
            'https': _PinnedHTTPSConnectionPool,
        }

    def _new_pool(
        self,
        scheme: str,
        host: str,
        port: int,
        request_context: dict[str, Any] | None = None,
    ) -> HTTPConnectionPool:
        pool = super()._new_pool(scheme, host, port, request_context)
        pool.conn_kw['pinned_ip'] = self._pinned_ip
        return pool


class _PinnedHTTPAdapter(HTTPAdapter):
    """Route both schemes through connections pinned to one validated address."""

    def __init__(self, pinned_ip: str) -> None:
        self._pinned_ip = pinned_ip
        super().__init__()

    @override
    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = False,
        **pool_kwargs: Any,
    ) -> None:
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block
        self.poolmanager = _PinnedPoolManager(
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            pinned_ip=self._pinned_ip,
            **pool_kwargs,
        )


@dataclass(frozen=True)
class WebhookResponse:
    """Normalized webhook response returned by adapter implementations."""

    status_code: int
    body: Any
    headers: dict[str, str]


class RequestsWebhookAdapter:
    """HTTP client adapter using requests.

    TLS verification behavior:
    - If verify_tls=False: disables TLS verification (not recommended except local dev).
    - Else if ca_bundle provided: uses that path for verification (PEM file or directory).
    - Else if env var REQUESTS_CA_BUNDLE or SSL_CERT_FILE is set: uses that.
    - Else: requests default (certifi).

    Body handling:
    - dict/list => JSON
    - otherwise => raw data

    Response handling:
    - parse JSON if possible; else text
    """

    def __init__(
        self,
        *,
        verify_tls: bool = True,
        ca_bundle: str | None = None,
        enforce_ssrf_policy: bool = True,
    ) -> None:
        """Initialize webhook TLS verification settings.

        :param enforce_ssrf_policy: Reject URLs that resolve to private, loopback or
            link-local addresses. Disable only for administrator-configured endpoints
            that legitimately live on an internal network, such as a SIEM collector.
        """
        self.verify_tls = verify_tls
        self.ca_bundle = ca_bundle
        self.enforce_ssrf_policy = enforce_ssrf_policy

    def _resolve_verify(self) -> bool | str:
        if not self.verify_tls:
            return False

        if self.ca_bundle:
            return self.ca_bundle

        env_bundle = os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('SSL_CERT_FILE')
        if env_bundle:
            return env_bundle

        candidates = (
            Path('/etc/ssl/cert.pem'),
            Path('/etc/ssl/certs/ca-certificates.crt'),
            Path('/etc/ssl/certs'),
        )
        for candidate in candidates:
            if candidate.exists():
                return str(candidate)

        return True

    def _check_destination(self, url: str) -> tuple[str, ...] | None:
        """Apply SSRF host restrictions unless the caller opted out for a trusted endpoint."""
        if not self.enforce_ssrf_policy:
            return None
        try:
            return validate_webhook_url(url)
        except WebhookUrlError as exc:
            raise ValueError(str(exc)) from exc

    @staticmethod
    def _read_response(resp: requests.Response) -> tuple[dict[str, str], Any]:
        """Read a bounded response body and parse JSON when possible."""
        try:
            resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
            raw_body = bytearray()
            for chunk in resp.iter_content(chunk_size=READ_CHUNK_BYTES):
                raw_body.extend(chunk)
                if len(raw_body) > MAX_RESPONSE_BYTES:
                    error_msg = 'Webhook response exceeds the maximum permitted size.'
                    raise RuntimeError(error_msg)
        finally:
            resp.close()

        if raw_body:
            try:
                parsed_body: Any = json.loads(raw_body)
            except (ValueError, UnicodeDecodeError):
                parsed_body = raw_body.decode('utf-8', errors='replace')
        else:
            parsed_body = ''
        return resp_headers, parsed_body

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Any,
        timeout_seconds: int,
    ) -> WebhookResponse:
        """Execute one webhook HTTP request and normalize the response."""
        normalized_method = method.upper().strip()
        if normalized_method not in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE'}:
            error_msg = f'Unsupported method: {method}'
            raise ValueError(error_msg)

        addresses = self._check_destination(url)
        verify = self._resolve_verify()
        request_kwargs: dict[str, Any] = {
            'headers': headers or {},
            'verify': verify,
        }

        if body is None:
            pass
        elif isinstance(body, (dict, list)):
            request_kwargs['json'] = body
        else:
            request_kwargs['data'] = body

        session = requests.Session()
        session.trust_env = addresses is None
        if addresses:
            adapter = _PinnedHTTPAdapter(addresses[0])
            session.mount('http://', adapter)
            session.mount('https://', adapter)
        try:
            try:
                resp = session.request(
                    normalized_method,
                    url,
                    timeout=timeout_seconds,
                    allow_redirects=False,
                    stream=True,
                    **request_kwargs,
                )
            except requests.exceptions.SSLError as exc:
                error_msg = (
                    'TLS verification failed while calling webhook.\n'
                    'Fix options:\n'
                    '- Install newer CA certificates in the runtime (container/VM).\n'
                    '- If you are behind a corporate proxy, add the corporate root CA to the OS trust store.\n'
                    '- Or configure REQUESTS_CA_BUNDLE=/path/to/ca-bundle.pem '
                    '(or SSL_CERT_FILE=...).\n'
                    f'Effective verify setting was: {verify!r}\n'
                    f'Original error: {exc!r}'
                )
                raise RuntimeError(error_msg) from exc

            resp_headers, parsed_body = self._read_response(resp)
        finally:
            session.close()

        return WebhookResponse(
            status_code=int(resp.status_code),
            body=parsed_body,
            headers=resp_headers,
        )
