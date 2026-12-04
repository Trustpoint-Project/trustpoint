# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 100, rounds: 5, requests: 500
- Concurrency: 20
- Wall time: 13.56 s
- Throughput: 36.9 cert/s
- Success: 500 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 521, p90 622, p95 674, p99 804, max 883

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 22.93 | 1.691 | 0.047 | 1.645 | 860 MB |
| postgres | 11.43 | 0.843 | 0.049 | 0.794 | 246 MB |

- Net CPU per certificate: 66.11 ms
- Certificates per CPU-second: 15.1
- Net CPU cores used in total: 2.438

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
