# EST enrollment load test

- Target: `https://127.0.0.1:443/.well-known/est/protocoltest-est/tls_server/simpleenroll`
- Domain/profile: `protocoltest-est` / `tls_server` (EC)
- Devices: 100, rounds: 5, requests: 500
- Concurrency: 10
- Wall time: 11.09 s
- Throughput: 45.1 cert/s
- Success: 500 (100.0%), failed: 0, HTTP 429: 0
- Latency ms: p50 217, p90 262, p95 276, p99 307, max 374

## Server cost

| Container | CPU s | Avg cores | Idle cores | Net cores | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| trustpoint | 19.10 | 1.722 | 0.045 | 1.676 | 939 MB |
| postgres | 9.35 | 0.843 | 0.039 | 0.804 | 169 MB |

- Net CPU per certificate: 55.02 ms
- Certificates per CPU-second: 18.2
- Net CPU cores used in total: 2.480

## How to read this

`Certificates per CPU-second` is the server-side efficiency of this workload. Divide the required onboarding rate by it to get a starting core count, then add headroom for TLS, admin traffic, background jobs and PostgreSQL peaks. Memory is reported as the observed peak of the listed containers.
