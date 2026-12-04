# EST enrollment performance test

Measures how much CPU and memory Trustpoint needs to enroll devices over EST with
username/password. Use it to size a deployment, not to benchmark cryptographic hardware.

## What it does

1. Creates N real devices in the `protocoltest-est` domain (or `protocoltest-rest` for RSA).
2. Temporarily raises the Nginx per-IP enrollment limit from 20 req/s.
3. Sends one EST `simpleenroll` request per device per round, with a fresh key and CSR
   every time so workflow deduplication cannot make later rounds cheap.
4. Reads the container cgroup counters for CPU time and memory while the run is active.
5. Writes `reports/perf/est-loadtest.md` and `.json`.

The load generator runs on the Docker host, so client CPU stays out of the server numbers.
It goes through Nginx and TLS, exactly like a device would.

Results from the reference run are documented in
`docs/source/features/management/performance.md`.

## Prerequisites

- The Docker Compose stack is running (`docker compose up -d`) and reachable at
  `https://127.0.0.1/`.
- A development or demo database. The test adds devices and issued certificates and does
  not clean them up.
- For RSA runs, OpenSSL is not needed, but the `protocoltest-rest` domain uses an RSA-2048
  CA, so every CSR must be RSA-2048 as well. This is handled by `--algorithm rsa`.

## Run

```bash
# Default: 100 devices, 5 enrollments each (500 requests), 10 concurrent, EC P-256.
bash tests/perf/run_est_loadtest.sh

# A shorter first run.
bash tests/perf/run_est_loadtest.sh --devices 20 --rounds 2 --concurrency 5

# RSA-2048 issuance instead of EC P-256.
bash tests/perf/run_est_loadtest.sh --algorithm rsa --devices 50 --rounds 3
```

Useful options:

| Option | Meaning |
| --- | --- |
| `--devices N` | Number of distinct devices. |
| `--rounds N` | Enrollments per device. More rounds = steadier numbers. |
| `--concurrency N` | Concurrent requests. Start at 10, raise until latency grows faster than throughput. |
| `--algorithm ec\|rsa` | Key/signature family. Default `ec` (P-256). |
| `--no-raise-limit` | Keep the 20 req/s Nginx limit. Useful only to confirm the limiter works. |
| `--output-dir DIR` | Where reports are written. Default `reports/perf`. |

## Reading the report

The important line is:

```
- Certificates per CPU-second: 18.2
```

That is how many certificates one server CPU core can issue per second for this workload.
Rough core count for a target onboarding rate:

```
cores = (target certificates per second / certificates per CPU-second) × safety factor
```

Use a safety factor of at least 2 for TLS handshakes, admin traffic, background workflows,
CRL generation and PostgreSQL peaks. Round up.

Example: 100 devices should onboard within 5 minutes = 0.33 cert/s. At 15 certs/CPU-s that
is about 0.02 cores, so a 1 vCPU deployment is already oversized for this workload. The real
driver at that scale is memory and disk, not CPU. RSA-2048 issuance measured lower, about
11-12 certs/CPU-s.

`Net CPU cores used in total` is the actual average core count during the run, with idle
usage subtracted. If it is far below your target hardware, the test confirms the hardware
is oversized rather than telling you the minimum.

Latency percentiles matter for the device experience. A p95 above a few seconds usually
means the concurrency is higher than the four Gunicorn workers can serve, not that the
machine is too small.

## Finding the minimum CPU

The stack uses `docker update` to cap CPUs without rebuilding anything:

```bash
# Record the current limit (0 means unlimited).
docker inspect -f '{{.HostConfig.NanoCpus}}' trustpoint

# Cap Trustpoint at one core, run the test, then restore the limit.
docker update --cpus 1 trustpoint
bash tests/perf/run_est_loadtest.sh --devices 100 --rounds 5
docker update --cpus 4 trustpoint   # or the original value
```

Repeat with 1, 2 and 4 cores. The point where throughput stops improving, or p95 latency
starts climbing, is the practical ceiling. Postgres is a separate container; cap it too if
you want to size a single box:

```bash
docker update --cpus 1 postgres
```

## Reducing the baseline memory

Measured with PSS on the demo stack, at idle:

| Component | Memory |
| --- | ---: |
| 4 Gunicorn workers without preload | 635 MB |
| 4 Gunicorn workers with preload (fresh) | 203 MB |
| qcluster (2 workers, fresh) | 188 MB |
| Nginx (one worker per CPU) | 10 MB |
| PostgreSQL (working set) | ~65-100 MB |

Gunicorn preloads the application once and forks, which shares that heap at startup. After
serving traffic the shared pages are dirtied, and the four workers grow back to roughly
604 MB PSS together, so the steady-state benefit is small unless you also reduce the worker
count.

Tune the process counts in `.env`:

```dotenv
TRUSTPOINT_GUNICORN_WORKERS=4
TRUSTPOINT_QCLUSTER_WORKERS=1
```

The runtime command lives in the image, so rebuild the service after changing it:

```bash
docker compose up -d --build --no-deps trustpoint
```

Worker count is the effective steady-state lever: 4 workers sustain about 38 EC cert/s at
~604 MB PSS, while 2 workers sustain about 23 EC cert/s at ~246 MB PSS. Nginx is not worth
tuning at ~10 MB total.

The practical memory minimum is 2 GB for the default four-worker configuration. A 1 GB host
only works with two Gunicorn workers and one qcluster worker, and leaves little headroom for
the operating system and page cache. For 15 endpoints renewing weekly, that reduced
configuration is the right choice; enrollment throughput does not require more CPU.

## Caveats

- This runs on Docker Desktop for macOS. Absolute numbers are not production numbers; the
  Linux VM and shared CPU make them indicative. Use the same script on the target Linux
  host for the final sizing.
- Only EST username/password enrollment is covered. CMP, SCEP, EST onboarding with a
  domain credential, OPC UA GDS Push and AWI/API traffic are separate workloads.
- The script copies `perf_seed_est.py` into the running container. A rebuilt image will not
  contain it unless the file is baked in.
- The test issues real certificates. Every run adds rows to PostgreSQL. Do not point it at
  a production instance.
- The Nginx limit is restored on exit, including on failure. If the container is recreated
  while the script runs, the limit returns to the image default automatically.
