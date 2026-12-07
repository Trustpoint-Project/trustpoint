# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 10, rounds: 5, requests: 50
- Concurrency: 5
- Wall time: 1.71 s
- Throughput: 29.2 cert/s
- Success: 50 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 143, p90 237, p95 360, p99 489, max 514

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 2.70 | 1.576 | 0.043 | 1.532 | 595 MB |
| postgres | 1.28 | 0.746 | 0.050 | 0.696 | 154 MB |

- Net CPU per certificate: 76.32 ms
- Certificates per CPU-second: 13.1
- Net CPU cores used in total: 2.228

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
