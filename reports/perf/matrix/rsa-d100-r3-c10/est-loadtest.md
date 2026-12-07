# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-rest/tls_server/simpleenroll`
- Domain/profile: `protocoltest-rest` / `tls_server` (RSA)
- Devices: 100, rounds: 3, requests: 300
- Concurrency: 10
- Wall time: 10.27 s
- Throughput: 29.2 cert/s
- Success: 300 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 337, p90 387, p95 401, p99 441, max 498

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 19.87 | 1.934 | 0.041 | 1.893 | 887 MB |
| postgres | 6.77 | 0.659 | 0.040 | 0.618 | 262 MB |

- Net CPU per certificate: 86.01 ms
- Certificates per CPU-second: 11.6
- Net CPU cores used in total: 2.511

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
