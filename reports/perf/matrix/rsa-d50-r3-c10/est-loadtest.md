# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-rest/tls_server/simpleenroll`
- Domain/profile: `protocoltest-rest` / `tls_server` (RSA)
- Devices: 50, rounds: 3, requests: 150
- Concurrency: 10
- Wall time: 5.33 s
- Throughput: 28.2 cert/s
- Success: 150 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 343, p90 404, p95 415, p99 450, max 466

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 10.18 | 1.910 | 0.045 | 1.865 | 883 MB |
| postgres | 3.48 | 0.654 | 0.043 | 0.611 | 265 MB |

- Net CPU per certificate: 87.94 ms
- Certificates per CPU-second: 11.4
- Net CPU cores used in total: 2.476

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
