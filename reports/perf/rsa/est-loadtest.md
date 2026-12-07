# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-rest/tls_server/simpleenroll`
- Domain/profile: `protocoltest-rest` / `tls_server` (RSA)
- Devices: 20, rounds: 2, requests: 40
- Concurrency: 5
- Wall time: 1.11 s
- Throughput: 36.1 cert/s
- Success: 40 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 132, p90 163, p95 170, p99 198, max 199

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 2.36 | 2.129 | 0.053 | 2.076 | 940 MB |
| postgres | 0.76 | 0.685 | 0.059 | 0.626 | 170 MB |

- Net CPU per certificate: 74.79 ms
- Certificates per CPU-second: 13.4
- Net CPU cores used in total: 2.702

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
