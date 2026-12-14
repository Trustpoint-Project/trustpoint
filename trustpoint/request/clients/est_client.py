# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""EST (Enrollment over Secure Transport) client implementation."""

from __future__ import annotations

import base64
import tempfile
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING

import requests
from cryptography.hazmat.primitives import serialization
from trustpoint_core.serializer import CertificateCollectionSerializer

from trustpoint.logger import LoggerMixin
from trustpoint.settings import DOCKER_CONTAINER

if TYPE_CHECKING:
    from cryptography import x509
    from cryptography.x509 import CertificateSigningRequest

    from request.request_context import EstBaseRequestContext


# Constants for RFC 7030 compliance
DEFAULT_EST_PORT = 443
DEFAULT_EST_TIMEOUT = 30
MAX_EST_RESPONSE_BYTES = 1024 * 1024


class EstClientError(Exception):
    """Base exception for EST client errors."""


class EstClient(LoggerMixin):
    """EST client for communicating with EST servers according to RFC 7030.

    This client implements the EST protocol for certificate enrollment,
    specifically supporting the simpleenroll operation.

    The client uses an EstBaseRequestContext to configure the connection
    and authentication parameters.
    """

    def __init__(self, context: EstBaseRequestContext, timeout: int = DEFAULT_EST_TIMEOUT) -> None:
        """Initialize the EST client from a request context.

        Args:
            context: EST request context containing server configuration and credentials.
            timeout: Request timeout in seconds (default: 30).

        Raises:
            EstClientError: If required context fields are missing.
        """
        if not context.est_server_host:
            msg = 'est_server_host is required in EstBaseRequestContext'
            raise EstClientError(msg)

        if not context.est_server_truststore:
            msg = 'est_server_truststore is required in EstBaseRequestContext'
            raise EstClientError(msg)

        self.context = context
        self.timeout = timeout

    def _build_url(self, path: str | None = None) -> str:
        """Build the full EST server URL.

        Args:
            path: Optional path override. If not provided, uses context.est_server_path
                  or defaults to /.well-known/est/simpleenroll.

        Returns:
            The complete URL for the EST endpoint.
        """
        scheme = 'https'
        host = self.context.est_server_host
        port = self.context.est_server_port or DEFAULT_EST_PORT

        if path is None:
            path = self.context.est_server_path or '/.well-known/est/simpleenroll'

        if port == DEFAULT_EST_PORT:
            return f'{scheme}://{host}{path}'
        return f'{scheme}://{host}:{port}{path}'

    def _prepare_csr_data(self, csr: CertificateSigningRequest) -> tuple[bytes, str]:
        """Prepare CSR data for transmission according to RFC 7030.

        Args:
            csr: The Certificate Signing Request to send.

        Returns:
            Tuple of (encoded_data, content_type) where encoded_data is the
            base64-encoded DER CSR and content_type is the MIME type.
        """
        csr_der = csr.public_bytes(encoding=serialization.Encoding.DER)
        csr_b64 = base64.b64encode(csr_der)

        content_type = 'application/pkcs10'

        self.logger.debug('Prepared CSR: %d bytes DER, %d bytes base64-encoded', len(csr_der), len(csr_b64))

        return csr_b64, content_type

    def _parse_response(
        self, response_data: bytes, content_type: str, *, public_key_bytes: bytes
    ) -> tuple[x509.Certificate, list[x509.Certificate]]:
        """Parse the EST server response containing the issued certificate.

        Args:
            response_data: Raw response data from the server.
            content_type: Content-Type header from the response.
            public_key_bytes: DER-encoded SubjectPublicKeyInfo from the CSR.

        Returns:
            The issued certificate and the other certificates supplied by the server.

        Raises:
            EstClientError: If the response cannot be parsed.
        """
        if 'application/pkcs7-mime' not in content_type:
            msg = f'Unexpected content type in response: {content_type}'
            raise EstClientError(msg)

        try:
            pkcs7_der = base64.b64decode(response_data)

            certificates = CertificateCollectionSerializer.from_pkcs7_der(pkcs7_der).as_crypto()

            if not certificates:
                msg = 'No certificates found in PKCS#7 response'
                raise EstClientError(msg)

            matches = [
                cert
                for cert in dict.fromkeys(certificates)
                if cert.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
                == public_key_bytes
            ]
            if len(matches) != 1:
                msg = 'The EST response does not contain exactly one certificate matching the CSR key.'
                raise EstClientError(msg)
            issued_cert = matches[0]

        except (ValueError, TypeError) as e:
            msg = f'Failed to parse EST server response: {e!s}'
            raise EstClientError(msg) from e
        else:
            self.logger.info('Successfully parsed issued certificate: %s', issued_cert.subject.rfc4514_string())
            return issued_cert, [cert for cert in certificates if cert != issued_cert]

    def _write_temp_pem(self, content: str | bytes, suffix: str = '.pem') -> str:
        """Write PEM content to a temporary file and return its path."""
        text = content if isinstance(content, str) else content.decode('utf-8')
        with tempfile.NamedTemporaryFile(mode='w', suffix=suffix, delete=False) as tmp:
            try:
                tmp.write(text)
                tmp.flush()
            except OSError:
                Path(tmp.name).unlink(missing_ok=True)
                raise
            return tmp.name

    def _prepare_ca_bundle(self) -> str:
        """Write the CA truststore to a temporary PEM file."""
        if self.context.est_server_truststore is None:
            msg = 'EST server truststore is not configured'
            raise EstClientError(msg)
        ca_pem = self.context.est_server_truststore.get_certificate_collection_serializer().as_pem()
        return self._write_temp_pem(ca_pem)

    def _prepare_auth(self) -> tuple[tuple[str, str] | None, tuple[str, str] | None, list[str]]:
        """Prepare authentication parameters for an EST request."""
        temp_files: list[str] = []

        # Prefer mTLS client certificate authentication
        if self.context.est_client_cert_pem and self.context.est_client_key_pem:
            self.logger.debug('Using mTLS client certificate authentication')
            cert_path = self._write_temp_pem(self.context.est_client_cert_pem)
            try:
                key_path = self._write_temp_pem(self.context.est_client_key_pem)
            except (OSError, UnicodeError):
                Path(cert_path).unlink(missing_ok=True)
                raise
            temp_files.extend([cert_path, key_path])
            return None, (cert_path, key_path), temp_files

        # Fall back to HTTP Basic Authentication
        if self.context.est_username and self.context.est_password:
            self.logger.debug('Using HTTP Basic Authentication for user: %s', self.context.est_username)
            return (self.context.est_username, self.context.est_password), None, temp_files

        return None, None, temp_files

    def simple_enroll(self, csr: CertificateSigningRequest) -> tuple[x509.Certificate, list[x509.Certificate]]:
        """Perform simple enrollment by sending a CSR to the EST server.

        This implements the /simpleenroll operation defined in RFC 7030 section 4.2.

        Args:
            csr: The Certificate Signing Request to enroll.

        Returns:
            The issued certificate and the other certificates supplied by the EST server.

        Raises:
            EstClientError: If the enrollment fails.
        """
        url = self._build_url()
        self.logger.info('Enrolling CSR via EST simpleenroll: %s', url)

        csr_data, content_type = self._prepare_csr_data(csr)

        headers = {
            'Content-Type': content_type,
            'Content-Transfer-Encoding': 'base64',
            'Accept': 'application/pkcs7-mime',
        }

        if self.context.est_client_cert_pem and not DOCKER_CONTAINER:
            # When using mTLS, also forward the client certificate as an HTTP
            # header.  In production nginx terminates TLS and sets the
            # ``SSL_CLIENT_CERT`` header for Django.  The dev server
            # (``runserver_plus``) does not do this,
            raw_pem = (
                self.context.est_client_cert_pem
                if isinstance(self.context.est_client_cert_pem, str)
                else self.context.est_client_cert_pem.decode('utf-8')
            )
            headers['SSL-CLIENT-CERT'] = urllib.parse.quote(raw_pem, safe='')

        temp_ca_bundle_path = self._prepare_ca_bundle()
        auth_temp_files: list[str] = []
        try:
            auth, client_cert, auth_temp_files = self._prepare_auth()
            response = requests.post(
                url,
                data=csr_data,
                headers=headers,
                auth=auth,
                cert=client_cert,
                verify=temp_ca_bundle_path,
                timeout=self.timeout,
                stream=True,
                allow_redirects=False,
            )
            try:
                if response.status_code != requests.codes.ok:
                    msg = f'EST server returned error status {response.status_code}'
                    raise EstClientError(msg)

                body = bytearray()
                for chunk in response.iter_content(chunk_size=8192):
                    body.extend(chunk)
                    if len(body) > MAX_EST_RESPONSE_BYTES:
                        msg = 'EST response is too large.'
                        raise EstClientError(msg)
                issued_cert, chain = self._parse_response(
                    bytes(body),
                    response.headers.get('Content-Type', ''),
                    public_key_bytes=csr.public_key().public_bytes(
                        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                    ),
                )
            finally:
                response.close()
        except requests.exceptions.SSLError as e:
            msg = (
                'EST enrollment requires an HTTPS endpoint, but the TLS handshake with '
                f'{url} failed. Check the remote host, port, and path: {e!s}'
            )
            raise EstClientError(msg) from e
        except requests.exceptions.RequestException as e:
            msg = f'Failed to communicate with EST server: {e!s}'
            raise EstClientError(msg) from e
        else:
            self.logger.info('Successfully enrolled certificate via EST')
            return issued_cert, chain
        finally:
            Path(temp_ca_bundle_path).unlink(missing_ok=True)
            for path in auth_temp_files:
                Path(path).unlink(missing_ok=True)
