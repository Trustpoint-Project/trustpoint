# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 100, rounds: 5, requests: 500
- Concurrency: 10
- Wall time: 23.28 s
- Throughput: 21.5 cert/s
- Success: 500 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 459, p90 567, p95 593, p99 699, max 802

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 23.26 | 0.999 | 0.042 | 0.957 | 892 MB |
| postgres | 11.72 | 0.504 | 0.036 | 0.467 | 282 MB |

- Net CPU per certificate: 66.32 ms
- Certificates per CPU-second: 15.1
- Net CPU cores used in total: 1.424

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
