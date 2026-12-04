# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 50, rounds: 5, requests: 250
- Concurrency: 10
- Wall time: 6.44 s
- Throughput: 38.8 cert/s
- Success: 250 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 250, p90 302, p95 317, p99 344, max 352

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 10.79 | 1.677 | 0.041 | 1.636 | 602 MB |
| postgres | 5.34 | 0.829 | 0.037 | 0.792 | 157 MB |

- Net CPU per certificate: 62.52 ms
- Certificates per CPU-second: 16.0
- Net CPU cores used in total: 2.428

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
