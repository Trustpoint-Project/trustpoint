# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 100, rounds: 5, requests: 500
- Concurrency: 5
- Wall time: 12.55 s
- Throughput: 39.9 cert/s
- Success: 500 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 122, p90 170, p95 182, p99 217, max 275

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 21.11 | 1.682 | 0.036 | 1.646 | 603 MB |
| postgres | 10.43 | 0.832 | 0.044 | 0.788 | 181 MB |

- Net CPU per certificate: 61.09 ms
- Certificates per CPU-second: 16.4
- Net CPU cores used in total: 2.434

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
