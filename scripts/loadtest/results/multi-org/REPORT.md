## Same-host comparison (primary)

Rows `multi-org`, `control`, `control re-run` and `single-org` were recorded in one session on this host
(Linux x86_64, see ENV.txt) with the same image, concurrency (20), requests per run
(5000) and runs (3). Compare these with each other.

* `single-org`: the default fixture (1 org, 1 group, 100 users).
* `control`: the generated fixture with one org; same generator and grants as multi-org.
* `control re-run`: the `control` configuration measured again after the multi-org run;
  if it matches `control`, the multi-org delta is not drift accumulated over the session.
* `multi-org`: the generated fixture with 1000 orgs.

## Cross-host context only

Rows `baseline M1 x-host` (stage `baseline`, label `go`) and `go-pool M1 x-host` (stage `go-pool`,
label `go`) come from results recorded on Apple M1 Max (Darwin
arm64, Docker Desktop). They are shown for orientation; differences from the same-host rows
mix hardware with data shape and are not a measurement of either.

## Results

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| multi-org 1000x10x10 | 3 | 3604 | 5.4 | 5.0 | 10.0 | 13.5 | 35.5 | 0 |
| control 1x10x10 | 3 | 8864 | 2.1 | 1.7 | 4.5 | 12.0 | 22.2 | 0 |
| control re-run | 3 | 9403 | 2.0 | 1.5 | 4.3 | 11.3 | 16.2 | 0 |
| single-org 1x1x100 | 3 | 8903 | 2.1 | 1.6 | 4.8 | 11.5 | 24.0 | 0 |
| baseline M1 x-host | 3 | 1029 | 18.9 | 11.6 | 42.0 | 52.5 | 86.8 | 0 |
| go-pool M1 x-host | 3 | 5438 | 3.6 | 3.6 | 4.8 | 5.6 | 16.1 | 0 |

Per run:

| System | run | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms | errors | elapsed s |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| multi-org 1000x10x10 | go-1.json | 3604 | 5.4 | 5.0 | 10.2 | 13.9 | 26.3 | 0 | 1.4 |
| multi-org 1000x10x10 | go-2.json | 3629 | 5.4 | 5.0 | 9.9 | 13.5 | 35.5 | 0 | 1.4 |
| multi-org 1000x10x10 | go-3.json | 3562 | 5.4 | 5.1 | 10.0 | 13.4 | 23.0 | 0 | 1.4 |
| control 1x10x10 | control-1org-1.json | 8528 | 2.2 | 1.7 | 5.0 | 12.5 | 22.2 | 0 | 0.6 |
| control 1x10x10 | control-1org-2.json | 8864 | 2.1 | 1.7 | 4.5 | 12.0 | 18.7 | 0 | 0.6 |
| control 1x10x10 | control-1org-3.json | 9064 | 2.1 | 1.6 | 4.3 | 11.9 | 14.8 | 0 | 0.6 |
| control re-run | order-check-1.json | 9081 | 2.1 | 1.6 | 4.8 | 11.6 | 16.2 | 0 | 0.6 |
| control re-run | order-check-2.json | 9403 | 2.0 | 1.5 | 4.3 | 11.3 | 15.3 | 0 | 0.5 |
| control re-run | order-check-3.json | 9720 | 1.9 | 1.5 | 4.2 | 11.2 | 15.6 | 0 | 0.5 |
| single-org 1x1x100 | single-org-1.json | 9069 | 2.1 | 1.6 | 4.8 | 11.6 | 19.1 | 0 | 0.6 |
| single-org 1x1x100 | single-org-2.json | 8903 | 2.1 | 1.6 | 4.8 | 11.0 | 18.5 | 0 | 0.6 |
| single-org 1x1x100 | single-org-3.json | 8880 | 2.1 | 1.6 | 4.4 | 11.5 | 24.0 | 0 | 0.6 |
| baseline M1 x-host | go-1.json | 1029 | 18.9 | 11.6 | 42.0 | 52.5 | 67.4 | 0 | 4.9 |
| baseline M1 x-host | go-2.json | 1007 | 19.4 | 11.8 | 44.4 | 56.3 | 80.9 | 0 | 5.0 |
| baseline M1 x-host | go-3.json | 1090 | 18.0 | 10.4 | 41.0 | 52.3 | 86.8 | 0 | 4.6 |
| go-pool M1 x-host | go-1.json | 4835 | 4.1 | 3.8 | 6.1 | 9.7 | 16.1 | 0 | 1.0 |
| go-pool M1 x-host | go-2.json | 5438 | 3.6 | 3.6 | 4.8 | 5.6 | 8.0 | 0 | 0.9 |
| go-pool M1 x-host | go-3.json | 5564 | 3.5 | 3.4 | 4.8 | 5.6 | 9.2 | 0 | 0.9 |

Errors by kind (HTTP statuses in the last column; `-` means none):

| System | timeout | connection_error | http_4xx | http_5xx | client_exception | HTTP status |
|---|---:|---:|---:|---:|---:|---|
| multi-org 1000x10x10 | 0 | 0 | 0 | 0 | 0 | - |
| control 1x10x10 | 0 | 0 | 0 | 0 | 0 | - |
| control re-run | 0 | 0 | 0 | 0 | 0 | - |
| single-org 1x1x100 | 0 | 0 | 0 | 0 | 0 | - |
| baseline M1 x-host | 0 | 0 | 0 | 0 | 0 | - |
| go-pool M1 x-host | 0 | 0 | 0 | 0 | 0 | - |
