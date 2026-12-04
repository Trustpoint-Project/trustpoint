# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 10, rounds: 5, requests: 50
- Concurrency: 10
- Wall time: 1.46 s
- Throughput: 34.2 cert/s
- Success: 50 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 262, p90 329, p95 344, p99 347, max 347

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 2.33 | 1.594 | 0.039 | 1.555 | 937 MB |
| postgres | 1.17 | 0.798 | 0.040 | 0.758 | 325 MB |

- Net CPU per certificate: 67.64 ms
- Certificates per CPU-second: 14.8
- Net CPU cores used in total: 2.312

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
