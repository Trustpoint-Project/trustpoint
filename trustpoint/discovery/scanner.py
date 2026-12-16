# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Scanner logic for industrial and standard network protocols."""

import concurrent.futures
import ipaddress
import logging
import socket
import ssl
from collections.abc import Callable, Iterator
from threading import Event
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)


class OTScanner:
    """Detects open ports and SSL certificates on network hosts."""

    DEFAULT_TIMEOUT = 0.8
    DEFAULT_WORKERS = 40

    def __init__(
        self, target_ports: list[int], timeout: float = DEFAULT_TIMEOUT, max_workers: int = DEFAULT_WORKERS
    ) -> None:
        """Initialize scanning parameters and shutdown event."""
        self.timeout = timeout
        self.max_workers = max_workers
        self.stop_requested = Event()
        self.target_ports = target_ports
        self.failed_hosts = 0

    def _get_ips_from_range(self, start_ip: str, end_ip: str) -> list[str]:
        """Generate a list of IPv4 addresses from a start and end point."""
        try:
            start = int(ipaddress.IPv4Address(start_ip))
            end = int(ipaddress.IPv4Address(end_ip))
            return [str(ipaddress.IPv4Address(ip)) for ip in range(start, end + 1)]
        except ValueError:
            return []

    def _resolve_hostname(self, ip: str) -> str:
        """Resolve hostnames using system name resolution and FQDN fallbacks."""
        if self.stop_requested.is_set():
            return ''

        try:
            hostname, _ = socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)
        except (OSError, socket.herror, socket.gaierror):
            try:
                name = socket.getfqdn(ip)
            except (OSError, UnicodeError):
                return ''
            else:
                return name if name != ip else ''
        else:
            return hostname

    def _get_ssl_info(self, sock: socket.socket, ip: str) -> dict[str, Any]:
        """Attempt a TLS handshake over the connected socket and extract certificate metadata."""
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert_bin = ssock.getpeercert(binary_form=True)
                if not cert_bin:
                    return {'ssl_open': False}
                cert = x509.load_der_x509_certificate(cert_bin, default_backend())
                try:
                    cert.verify_directly_issued_by(cert)
                    self_signed = True
                except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
                    self_signed = False
                return {
                    'ssl_open': True,
                    'cert_object': cert,
                    'is_self_signed': self_signed,
                    'issuer': cert.issuer.rfc4514_string(),
                    'subject': cert.subject.rfc4514_string(),
                }
        except (ssl.SSLError, OSError, ValueError):
            return {'ssl_open': False}

    def _scan_host(self, ip: str) -> dict[str, Any] | None:
        """Probe a single host for all target ports and security metadata."""
        if self.stop_requested.is_set():
            return None

        found_ports: list[int] = []
        result: dict[str, Any] = {'ip': ip, 'hostname': '', 'ports': found_ports, 'ssl_info': {}}
        tls_endpoints: dict[str, dict[str, Any]] = {}
        closed_ports: list[int] = []

        for port in self.target_ports:
            if self.stop_requested.is_set():
                return None
            try:
                with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                    found_ports.append(port)
                    ssl_data = self._get_ssl_info(sock, ip)
                    if ssl_data.get('ssl_open'):
                        tls_endpoints[str(port)] = ssl_data
            except ConnectionRefusedError:
                closed_ports.append(port)
            except OSError:
                continue

        if self.stop_requested.is_set() or not (found_ports or closed_ports):
            return None

        if closed_ports:
            result['closed_ports'] = closed_ports
        if tls_endpoints:
            result['ssl_info'] = {'endpoints': tls_endpoints}
        result['hostname'] = self._resolve_hostname(ip) if found_ports else ''
        return result

    def scan_network(
        self,
        start_ip: str,
        end_ip: str,
        *,
        should_stop: Callable[[], bool] | None = None,
    ) -> list[dict[str, Any]]:
        """Collect results for callers that need a full in-memory inventory."""
        return list(self.iter_scan_results(start_ip, end_ip, should_stop=should_stop))

    def iter_scan_results(
        self,
        start_ip: str,
        end_ip: str,
        *,
        should_stop: Callable[[], bool] | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield observations as hosts finish, while polling for cancellation."""
        self.stop_requested.clear()
        self.failed_hosts = 0
        ips = self._get_ips_from_range(start_ip, end_ip)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            pending = {executor.submit(self._scan_host, ip) for ip in ips}
            while pending:
                done, pending = concurrent.futures.wait(
                    pending,
                    timeout=0.25,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                if should_stop is not None and should_stop():
                    self.stop_requested.set()
                if self.stop_requested.is_set():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break
                for future in done:
                    try:
                        data = future.result()
                        if data is None:
                            self.failed_hosts += 1
                        else:
                            yield data
                    except concurrent.futures.CancelledError:
                        continue
                    except Exception:
                        self.failed_hosts += 1
                        logger.exception('Discovery host probe failed.')
