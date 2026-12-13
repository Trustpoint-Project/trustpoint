# Performance and Hardware Sizing

Measured on a development deployment for EST username/password enrollment of application
certificates. CMP, SCEP, onboarding, OPC UA GDS Push, AOKI, web UI traffic, and background
workflows are not covered. Repeat the test on the target hardware before fixing a
specification.

## Setup

Trustpoint 1.0.4 on macOS 25.5 with Docker Desktop 28.0.4, 12 CPUs and 7.65 GiB in the
Docker VM. Deployment: `docker-compose.yml`, nginx TLS, PostgreSQL container. The measurement
used 4 Gunicorn sync workers with preload and 2 Django-Q2 workers; the shipped defaults are now
2 and 2. Certificate
profile `tls_server`, key algorithms EC P-256 and RSA-2048. The load generator runs on the
host (`tests/perf/`).

Requests use a fresh key and CSR. The nginx per-IP limit (20 requests/s) is raised for each
run and restored afterwards. CPU and memory come from the container cgroups.

## Results

### EC P-256

100 devices, 5 enrollments each (500 requests):

| Concurrency | Wall time | Throughput | p95 | App cores | DB cores | Total cores |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 5 | 12.55 s | 39.9 cert/s | 182 ms | 1.65 | 0.79 | 2.43 |
| 10 | 13.22 s | 37.8 cert/s | 362 ms | 1.65 | 0.76 | 2.40 |
| 20 | 13.56 s | 36.9 cert/s | 674 ms | 1.64 | 0.79 | 2.44 |

Throughput plateaus at 37-40 cert/s. Concurrency above 5 adds latency, not throughput. The
application uses about 1.65 cores, so CPU capacity does not explain the plateau; a
serialized part of the enrollment path is the likely constraint.

A 50-device run measured 38.8 cert/s and a 10-device run 34.2 cert/s at concurrency 10.
Per-certificate cost is stable beyond 50 devices.

### RSA-2048

At concurrency 10, 50 devices with 3 enrollments each measured 28.2 cert/s; 100 devices with
3 enrollments each measured 29.2 cert/s. CPU per certificate was 86-88 ms, about 1.4 times
EC P-256.

### CPU limits

EC, 100 devices with 5 enrollments each, concurrency 10. Both the Trustpoint and PostgreSQL
containers were capped:

| CPUs per container | Wall time | Throughput | p95 | Total cores |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 23.28 s | 21.5 cert/s | 593 ms | 1.42 |
| 2 | 13.34 s | 37.5 cert/s | 352 ms | 2.44 |
| 12 (effectively uncapped) | 13.22 s | 37.8 cert/s | 362 ms | 2.40 |

Two cores per container reach the uncapped throughput. One core still handles 21.5 cert/s.

### Workers and memory

500 EC enrollments, concurrency 10:

| Gunicorn workers | Throughput | Gunicorn PSS after load |
| ---: | ---: | ---: |
| 2 | 23.2 cert/s | 246 MB |
| 4 | 37.8 cert/s | 604 MB |

The 2-worker throughput is indicative; it used a temporary instance over plain HTTP. Worker
count is the effective steady-state memory lever.

| State | Working set | Cgroup | Anonymous | Gunicorn PSS | qcluster PSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fresh, idle | 410 MiB | 411 MiB | 400 MiB | 203 MB | 188 MB |
| After the runs | 866 MiB | 898 MiB | 845 MiB | 604 MB | 236 MB |

Preload reduces cold-start Gunicorn memory from about 635 MB to about 200 MB PSS, but the
benefit erodes as workers dirty shared pages. After traffic, four workers are back to about
604 MB. Preload helps startup and idle footprint, not the post-load high-water mark.

PostgreSQL used 65-100 MiB working set at idle, with 13 MiB anonymous. Its cgroup total was
138 MiB, mostly reclaimable page cache; under load the cgroup peak was 262-325 MB.

## Sizing

Plan for the loaded memory, not the fresh idle figure.

| Workload | CPU | RAM | Configuration |
| --- | --- | --- | --- |
| 15 endpoints, weekly renewal | 1 vCPU | 1 GB dedicated; 2 GB comfortable | 2 Gunicorn workers, 1 qcluster worker |
| 10-100 devices, onboarding bursts | 2 vCPU | 2 GB minimum, 4 GB comfortable | Default 2 Gunicorn workers, 2 qcluster workers |
| Sustained high enrollment | 2+ vCPU | 4 GB | 4 Gunicorn workers, 2 qcluster workers; investigate the serialized path first |

For 15 endpoints renewing weekly, the average rate is about 0.000025 cert/s; a burst of all
15 is a few seconds of work. CPU and throughput are not sizing factors. One vCPU and 1 GB
are sufficient on a dedicated host with `TRUSTPOINT_GUNICORN_WORKERS=2` and
`TRUSTPOINT_QCLUSTER_WORKERS=1`. Use 2 GB if the host runs other services. The
single qcluster worker is only safe without network discovery: a scan can run up
to 30 minutes and delays the one-minute CMP confirmation expiry sweep, CRL
generation and notifications.

For 10-100 devices, enrollment CPU is not the constraint; memory and disk are.

The four-worker configuration measured about 845 MiB anonymous after load, so 2 GB
is the practical minimum there. The 2-worker figure (~500 MiB) is an estimate from the
measured Gunicorn, qcluster, and nginx shares; the full container was not measured with that
worker count.

These figures exclude disk. Certificates, keys, and audit data grow with enrollment; size
storage from expected volume and retention.

## Caveats

- macOS Docker Desktop numbers; absolute Linux values will differ.
- The demo database already contained certificates and devices; a clean database may be faster.
- Only EST username/password enrollment is measured.
- The nginx rate limit was raised for each run and restored.
- The 2-worker comparison used plain HTTP; the main runs used nginx and TLS.
- OS and Docker overhead were not measured; sizing reserves memory for them.
- Memory totals include reclaimable page cache. Use the `docker stats` working set for
  limits and anonymous memory for process memory.

## Reproducing

See `tests/perf/README.md`.

```bash
bash tests/perf/run_est_loadtest.sh --devices 100 --rounds 5 --concurrency 10
bash tests/perf/run_est_loadtest.sh --algorithm rsa --devices 50 --rounds 3 --concurrency 10
```

CPU sweep:

```bash
docker update --cpus 1 trustpoint postgres
bash tests/perf/run_est_loadtest.sh --devices 100 --rounds 5 --concurrency 10
docker update --cpus 2 trustpoint postgres
bash tests/perf/run_est_loadtest.sh --devices 100 --rounds 5 --concurrency 10
docker update --cpus 12 trustpoint postgres
```
