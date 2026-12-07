# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 100, rounds: 5, requests: 500
- Concurrency: 10
- Wall time: 13.34 s
- Throughput: 37.5 cert/s
- Success: 500 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 255, p90 317, p95 352, p99 573, max 666

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 22.52 | 1.688 | 0.046 | 1.641 | 900 MB |
| postgres | 11.32 | 0.848 | 0.052 | 0.796 | 300 MB |

- Net CPU per certificate: 65.05 ms
- Certificates per CPU-second: 15.4
- Net CPU cores used in total: 2.437

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
