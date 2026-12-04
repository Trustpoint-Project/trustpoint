# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 100, rounds: 5, requests: 500
- Concurrency: 10
- Wall time: 13.22 s
- Throughput: 37.8 cert/s
- Success: 500 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 250, p90 318, p95 361, p99 483, max 524

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 22.31 | 1.687 | 0.042 | 1.645 | 855 MB |
| postgres | 10.78 | 0.815 | 0.056 | 0.759 | 212 MB |

- Net CPU per certificate: 63.59 ms
- Certificates per CPU-second: 15.7
- Net CPU cores used in total: 2.404

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
