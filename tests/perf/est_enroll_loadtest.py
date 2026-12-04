#!/usr/bin/env python3
# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Concurrent EST enrollment load generator for Trustpoint.

Reads the device list printed by ``perf_seed_est`` and sends one EST simpleenroll request
per device per round. Every request uses a fresh key pair and CSR so the server cannot
deduplicate it by workflow fingerprint. The script measures client-side latency and
throughput, and reads the container cgroup counters to attribute CPU and memory to the
server containers.

Run it on the Docker host, not inside the container: client CPU then stays out of the
measured server numbers.

Example::

    uv run python tests/perf/est_enroll_loadtest.py --env /tmp/est-devices.json
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import subprocess
import sys
import threading
import time
import urllib3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from urllib3.exceptions import InsecureRequestWarning

urllib3.disable_warnings(InsecureRequestWarning)

RSA_KEY_SIZE = 2048
DEFAULT_ROUNDS = 5
DEFAULT_CONCURRENCY = 10


@dataclass
class EnrollmentTask:
    """One EST enrollment request."""

    device: str
    round: int
    csr_der: bytes


@dataclass
class EnrollmentResult:
    """Outcome of one EST enrollment request."""

    device: str
    round: int
    status: int | None
    latency_s: float
    response_bytes: int
    error: str | None


def build_tasks(devices: list[str], rounds: int, algorithm: str) -> list[EnrollmentTask]:
    """Builds a unique CSR for every device and round.

    Args:
        devices: Device common names, which double as EST usernames.
        rounds: Number of enrollments per device.
        algorithm: ``ec`` (P-256) or ``rsa`` (2048 bit), matching the domain CA.

    Returns:
        The enrollment tasks with freshly generated CSRs.
    """
    tasks: list[EnrollmentTask] = []
    total = len(devices) * rounds
    started = time.perf_counter()
    for index, device in enumerate(devices, start=1):
        for round_number in range(1, rounds + 1):
            key = (
                ec.generate_private_key(ec.SECP256R1())
                if algorithm == 'ec'
                else rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
            )
            csr = (
                x509.CertificateSigningRequestBuilder()
                .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, device)]))
                .sign(key, hashes.SHA256())
            )
            tasks.append(
                EnrollmentTask(
                    device=device,
                    round=round_number,
                    csr_der=csr.public_bytes(serialization.Encoding.DER),
                )
            )
        if index % 25 == 0 or index == len(devices):
            print(f'  generated CSRs for {index}/{len(devices)} devices ({total} requests)', file=sys.stderr)
    print(f'CSR generation took {time.perf_counter() - started:.1f}s', file=sys.stderr)
    return tasks


def run_task(
    task: EnrollmentTask,
    url: str,
    password: str,
    verify: bool | str,
    timeout: float,
) -> EnrollmentResult:
    """Sends one EST enrollment request and records latency and outcome."""
    started = time.perf_counter()
    try:
        response = requests.post(
            url,
            data=task.csr_der,
            headers={'Content-Type': 'application/pkcs10'},
            auth=(task.device, password),
            verify=verify,
            timeout=timeout,
        )
        latency = time.perf_counter() - started
        error = None if response.status_code == 200 else response.text[:200]
        return EnrollmentResult(
            device=task.device,
            round=task.round,
            status=response.status_code,
            latency_s=latency,
            response_bytes=len(response.content),
            error=error,
        )
    except Exception as exc:  # noqa: BLE001 - a failed request must not abort the run
        return EnrollmentResult(
            device=task.device,
            round=task.round,
            status=None,
            latency_s=time.perf_counter() - started,
            response_bytes=0,
            error=f'{type(exc).__name__}: {exc}',
        )


def percentile(sorted_values: list[float], fraction: float) -> float:
    """Returns a linearly interpolated percentile from sorted values.

    Args:
        sorted_values: Ascending values.
        fraction: Percentile as a fraction between 0 and 1.

    Returns:
        The interpolated value, or 0 for an empty list.
    """
    if not sorted_values:
        return 0.0
    position = (len(sorted_values) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def read_container_file(container: str, path: str) -> str | None:
    """Reads a file from a container, returning None when it is unavailable."""
    try:
        result = subprocess.run(
            ['docker', 'exec', container, 'cat', path],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def read_cpu_seconds(container: str) -> float | None:
    """Reads the container's cumulative CPU time in seconds (cgroup v2 or v1)."""
    cpu_stat = read_container_file(container, '/sys/fs/cgroup/cpu.stat')
    if cpu_stat:
        for line in cpu_stat.splitlines():
            if line.startswith('usage_usec '):
                return int(line.split()[1]) / 1_000_000
    usage = read_container_file(container, '/sys/fs/cgroup/cpuacct/cpuacct.usage')
    if usage and usage.isdigit():
        return int(usage) / 1_000_000_000
    return None


def read_memory_bytes(container: str) -> int | None:
    """Reads the container's current memory usage in bytes."""
    for path in ('/sys/fs/cgroup/memory.current', '/sys/fs/cgroup/memory/memory.usage_in_bytes'):
        value = read_container_file(container, path)
        if value and value.isdigit():
            return int(value)
    return None


class MemorySampler(threading.Thread):
    """Polls container memory while the load test runs."""

    def __init__(self, containers: list[str], interval: float = 0.5) -> None:
        super().__init__(daemon=True)
        self.containers = containers
        self.interval = interval
        self.peak: dict[str, int] = dict.fromkeys(containers, 0)
        self._stop_event = threading.Event()

    def run(self) -> None:
        """Samples memory until stopped."""
        while not self._stop_event.is_set():
            for container in self.containers:
                current = read_memory_bytes(container)
                if current is not None:
                    self.peak[container] = max(self.peak[container], current)
            self._stop_event.wait(self.interval)

    def stop(self) -> None:
        """Stops sampling and waits for the thread to finish."""
        self._stop_event.set()
        self.join(timeout=5)


def measure_idle_cpu(containers: list[str], seconds: float) -> dict[str, float]:
    """Measures idle CPU usage so it can be subtracted from the load numbers."""
    if seconds <= 0:
        return dict.fromkeys(containers, 0.0)
    before = {container: read_cpu_seconds(container) for container in containers}
    time.sleep(seconds)
    after = {container: read_cpu_seconds(container) for container in containers}
    return {
        container: (after[container] - before[container])
        for container in containers
        if before[container] is not None and after[container] is not None
    }


def write_json_report(path: Path | None, report: dict[str, Any]) -> None:
    """Writes the JSON report when a path was given."""
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding='utf-8')


def format_markdown(report: dict[str, Any]) -> str:
    """Renders a compact Markdown summary of the run."""
    latency = report['latency_ms']
    lines = [
        '# EST enrollment load test',
        '',
        f'- Target: `{report["url"]}`',
        f'- Domain/profile: `{report["domain"]}` / `{report["cert_profile"]}` ({report["key_algorithm"].upper()})',
        f'- Devices: {report["devices"]}, rounds: {report["rounds"]}, requests: {report["requests_total"]}',
        f'- Concurrency: {report["concurrency"]}',
        f'- Wall time: {report["wall_s"]:.2f} s',
        f'- Throughput: {report["throughput_per_s"]:.1f} cert/s',
        f'- Success: {report["succeeded"]} ({report["success_rate_pct"]:.1f}%), '
        f'failed: {report["failed"]}, HTTP 429: {report["status_counts"].get("429", 0)}',
        f'- Latency ms: p50 {latency["p50"]:.0f}, p90 {latency["p90"]:.0f}, '
        f'p95 {latency["p95"]:.0f}, p99 {latency["p99"]:.0f}, max {latency["max"]:.0f}',
        '',
        '## Server cost',
        '',
        '| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |',
        '| --- | ---: | ---: | ---: | ---: | ---: |',
    ]
    for container in report['containers']:
        data = report['server'][container]
        lines.append(
            f'| {container} | {data["cpu_s"]:.2f} | {data["avg_cores"]:.3f} | '
            f'{data["idle_cores"]:.3f} | {data["net_cores"]:.3f} | {data["peak_memory_mb"]:.0f} MB |'
        )
    lines.extend(
        [
            '',
            f'- Net CPU per certificate: {report["cpu_ms_per_cert"]:.2f} ms',
            f'- Certificates per CPU-second: {report["certs_per_cpu_s"]:.1f}',
            f'- Net CPU cores used in total: {report["total_net_cores"]:.3f}',
            '',
            '## How to read this',
            '',
            '`Certificates per CPU-second` is the server-side efficiency of this workload. '
            'Divide the required onboarding rate by it to get a starting core count, then add '
            'headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is '
            'reported as the observed peak of the listed containers.',
            '',
        ]
    )
    return '\n'.join(lines)


def self_check() -> None:
    """Checks the statistics helpers without touching a server."""
    assert percentile([1.0, 2.0, 3.0, 4.0], 0.5) == 2.5
    assert percentile([1.0], 0.99) == 1.0
    assert percentile([], 0.5) == 0.0
    print('self-check OK')


def parse_args() -> argparse.Namespace:
    """Parses command line arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env', type=Path, help='JSON file printed by perf_seed_est.')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--rounds', type=int, default=DEFAULT_ROUNDS)
    parser.add_argument('--concurrency', type=int, default=DEFAULT_CONCURRENCY)
    parser.add_argument('--timeout', type=float, default=60.0)
    parser.add_argument('--cacert', help='Trust anchor for the server certificate. Defaults to no verification.')
    parser.add_argument('--containers', default='trustpoint,postgres', help='Containers whose CPU/memory to measure.')
    parser.add_argument('--idle-seconds', type=float, default=2.0)
    parser.add_argument('--json-out', type=Path)
    parser.add_argument('--md-out', type=Path)
    parser.add_argument('--self-check', action='store_true')
    return parser.parse_args()


def main() -> int:
    """Runs the load test."""
    args = parse_args()
    if args.self_check:
        self_check()
        return 0
    if args.env is None:
        print('--env is required unless --self-check is used', file=sys.stderr)
        return 2
    if args.rounds < 1 or args.concurrency < 1:
        print('--rounds and --concurrency must be at least 1', file=sys.stderr)
        return 2

    environment = json.loads(args.env.read_text(encoding='utf-8'))
    devices: list[str] = environment['devices']
    if not devices:
        print('The environment contains no devices.', file=sys.stderr)
        return 2

    url = f'https://{args.host}:{args.port}{environment["est_path"]}'
    verify: bool | str = args.cacert if args.cacert else False
    containers = [name.strip() for name in args.containers.split(',') if name.strip()]

    requests_total = len(devices) * args.rounds
    print(f'Preparing {requests_total} requests against {url}', file=sys.stderr)
    tasks = build_tasks(devices, args.rounds, environment['key_algorithm'])

    print(f'Measuring idle CPU for {args.idle_seconds:.0f}s', file=sys.stderr)
    idle_usage = measure_idle_cpu(containers, args.idle_seconds)
    idle_cores = {container: idle_usage.get(container, 0.0) / max(args.idle_seconds, 1e-9) for container in containers}

    memory_before = {container: read_memory_bytes(container) for container in containers}
    sampler = MemorySampler(containers)
    sampler.start()

    cpu_before = {container: read_cpu_seconds(container) for container in containers}
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
        results = list(
            executor.map(
                lambda task: run_task(task, url, environment['password'], verify, args.timeout),
                tasks,
            )
        )
    wall_s = time.perf_counter() - started
    sampler.stop()
    cpu_after = {container: read_cpu_seconds(container) for container in containers}

    latencies = sorted(result.latency_s * 1000 for result in results)
    status_counts: dict[str, int] = {}
    for result in results:
        key = str(result.status) if result.status is not None else 'error'
        status_counts[key] = status_counts.get(key, 0) + 1

    succeeded = status_counts.get('200', 0)
    server: dict[str, Any] = {}
    total_net_cores = 0.0
    total_cpu_s = 0.0
    for container in containers:
        before = cpu_before.get(container)
        after = cpu_after.get(container)
        cpu_s = (after - before) if before is not None and after is not None else 0.0
        avg_cores = cpu_s / wall_s if wall_s else 0.0
        net_cores = max(0.0, avg_cores - idle_cores.get(container, 0.0))
        total_net_cores += net_cores
        total_cpu_s += cpu_s
        peak_memory = max(filter(None, [memory_before.get(container), sampler.peak.get(container, 0)]), default=0)
        server[container] = {
            'cpu_s': cpu_s,
            'avg_cores': avg_cores,
            'idle_cores': idle_cores.get(container, 0.0),
            'net_cores': net_cores,
            'peak_memory_mb': peak_memory / (1024 * 1024),
        }

    cpu_ms_per_cert = (total_net_cores * wall_s * 1000 / requests_total) if requests_total else 0.0
    report: dict[str, Any] = {
        'url': url,
        'domain': environment['domain'],
        'cert_profile': environment['cert_profile'],
        'key_algorithm': environment['key_algorithm'],
        'devices': len(devices),
        'rounds': args.rounds,
        'concurrency': args.concurrency,
        'requests_total': requests_total,
        'wall_s': wall_s,
        'throughput_per_s': requests_total / wall_s if wall_s else 0.0,
        'succeeded': succeeded,
        'failed': requests_total - succeeded,
        'success_rate_pct': 100 * succeeded / requests_total if requests_total else 0.0,
        'status_counts': status_counts,
        'latency_ms': {
            'p50': percentile(latencies, 0.50),
            'p90': percentile(latencies, 0.90),
            'p95': percentile(latencies, 0.95),
            'p99': percentile(latencies, 0.99),
            'mean': statistics.fmean(latencies) if latencies else 0.0,
            'max': latencies[-1] if latencies else 0.0,
        },
        'containers': containers,
        'server': server,
        'total_net_cores': total_net_cores,
        'cpu_ms_per_cert': cpu_ms_per_cert,
        'certs_per_cpu_s': (1000 / cpu_ms_per_cert) if cpu_ms_per_cert else 0.0,
        'errors': [asdict(result) for result in results if result.status != 200][:20],
    }

    markdown = format_markdown(report)
    print(markdown)
    write_json_report(args.json_out, report)
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(markdown, encoding='utf-8')
    return 0 if succeeded else 1


if __name__ == '__main__':
    raise SystemExit(main())
