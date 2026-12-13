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
from typing import Any

import requests

from util.validation import ValidationError as WebhookUrlError
from util.validation import validate_webhook_url

MAX_RESPONSE_BYTES = 1_000_000
READ_CHUNK_BYTES = 65_536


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

    def _check_destination(self, url: str) -> None:
        """Apply SSRF host restrictions unless the caller opted out for a trusted endpoint."""
        if not self.enforce_ssrf_policy:
            return
        try:
            validate_webhook_url(url)
        except WebhookUrlError as exc:
            raise ValueError(str(exc)) from exc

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

        self._check_destination(url)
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

        try:
            resp = requests.request(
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

        return WebhookResponse(
            status_code=int(resp.status_code),
            body=parsed_body,
            headers=resp_headers,
        )
