# Load test: GET /api/rbac/v1/access/ (koku critical path)

This measures the one endpoint koku calls on its hot path. It records a baseline of
three configurations, then measures each optimization stage against that baseline:

1. **Django + Valkey (policy cache on)**: stock insights-rbac, the access policy cached per principal in Valkey.
2. **Django (policy cache off)**: the same service with `ACCESS_CACHE_ENABLED=False`.
3. **rbac-go, base**: rbac-go at commit `0356acd`, no connection pool settings.
4. **rbac-go, go-pool**: rbac-go at commit `d2c78c4`, with the Postgres connection pool sized.

Question this answers: does rbac-go need its own cache before on-prem rollout, or does
koku's per-user cache already cover it? The pool stage shows the first cheap fix on the
rbac-go side.
**Resolution (2026-11-19):** No rbac-side cache for now (pool fixed the Go tail; Mini
without cache beats Django+Valkey). Keep SPEC's conditional `go-redis` wording; no Jira.

Everything here is reproducible with the scripts in [scripts/loadtest/](../scripts/loadtest/).
Raw results, the environment record, the generated reports and the charts are committed
under [scripts/loadtest/results/](../scripts/loadtest/results/), one directory per stage.

## Recorded baseline

![GET /access/ baseline: latency and throughput](../scripts/loadtest/results/baseline/report.svg)

Median of 3 runs per configuration, 5000 measured requests per run, 100 users,
concurrency 20. Latencies in ms. Max is the worst single run. Full per-run numbers are
in [REPORT.md](../scripts/loadtest/results/baseline/REPORT.md). The baseline was not
changed by the later stages.

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Django + Valkey (policy cache on) | 3 | 890 | 20.5 | 18.9 | 32.6 | 42.7 | 738.7 | 0 |
| Django (policy cache off) | 3 | 325 | 55.2 | 53.5 | 77.7 | 91.2 | 788.5 | 0 |
| rbac-go base (no cache) | 3 | 1029 | 18.9 | 11.6 | 42.0 | 52.5 | 86.8 | 0 |

What the baseline says:

* **The Django cache is worth about 2.8×** on median latency (53.5 → 18.9 ms) and 2.7× on
  throughput (325 → 890 req/s).
* **rbac-go without a cache beats Django without one on every metric**: 4.6× lower median
  (11.6 vs 53.5 ms), 3.2× the throughput, and about 55–60% of Django's p95 and p99.
* **rbac-go without a cache has a better median and throughput than Django with its cache**,
  but a worse tail: p95 42.0 vs 32.6 ms, p99 52.5 vs 42.7 ms. The tail was the open problem,
  and the pool stage below addressed it ([Finding 2](#findings)).

## Stage: rbac-go with a sized connection pool (go-pool)

![rbac-go pool stage against the baseline](../scripts/loadtest/results/go-pool/report.svg)

The change is in [store.go](../internal/store/store.go), commit `d2c78c4`: the Postgres
pool sets `MaxOpenConns` 25, `MaxIdleConns` 25, `ConnMaxIdleTime` 5 min and
`ConnMaxLifetime` 30 min. Before, `database/sql` ran with its defaults, which keep only two
idle connections. The test
[pool_test.go](../internal/store/pool_test.go) asserts the open limit. Both SQLite and
Postgres 16 suites and the linter pass.

Same load profile as the baseline. Full per-run numbers are in
[REPORT.md](../scripts/loadtest/results/go-pool/REPORT.md).

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Django + Valkey (policy cache on) | 3 | 890 | 20.5 | 18.9 | 32.6 | 42.7 | 738.7 | 0 |
| Django (policy cache off) | 3 | 325 | 55.2 | 53.5 | 77.7 | 91.2 | 788.5 | 0 |
| rbac-go base (no cache) | 3 | 1029 | 18.9 | 11.6 | 42.0 | 52.5 | 86.8 | 0 |
| **rbac-go go-pool** | 3 | **5438** | **3.6** | **3.6** | **4.8** | **5.6** | **16.1** | 0 |

Against the rbac-go base row: 5.3× the throughput, 3.2× lower median, 8.8× lower p95,
9.4× lower p99, and the worst run's max drops from 86.8 to 16.1 ms.

Against Django with its cache on, the pool build is 6.1× the throughput with a p95 of 4.8
ms instead of 32.6 ms.

Verification that the faster responses are the same answer: a direct request for the same
user returns the same permission (`cost-management:*:*`, count 1) from rbac-go and from
Django. The load tool only counts status codes, so this check covers the body.

### The same change, measured natively

Same change, rbac-go as a host process, no containers. The SQLite row is a control: SQLite
keeps a single connection, so the pool change should not affect it.

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| rbac-go native, SQLite, before ([native](../scripts/loadtest/results/native/REPORT.md)) | 3 | 4495 | 4.3 | 3.7 | 9.7 | 13.8 | 28.2 | 0 |
| rbac-go native, SQLite, after ([native-pool](../scripts/loadtest/results/native-pool/REPORT.md)) | 3 | 4393 | 4.4 | 3.8 | 10.1 | 13.7 | 33.3 | 0 |
| rbac-go native, Postgres 16, before ([native](../scripts/loadtest/results/native/REPORT.md)) | 3 | 2729 | 7.0 | 2.3 | 23.9 | 29.1 | 54.5 | 0 |
| rbac-go native, Postgres 16, after ([native-pool](../scripts/loadtest/results/native-pool/REPORT.md)) | 3 | 12516 | 1.6 | 1.4 | 3.2 | 4.5 | 10.4 | 0 |

The Postgres row shows the pool is the cause of the tail, not the container or the VM: p95
falls from 23.9 to 3.2 ms with no Docker in the path. The SQLite control is unchanged within
noise.

## Concurrency sweep: where the pool stops mattering

![rbac-go concurrency sweep: container and native](../scripts/loadtest/results/concurrency/report.svg)

`MaxOpenConns` is 25. The baseline ran at concurrency 20, so the pool was never asked for
more than 20 connections. This stage raises concurrency to 50 and 100 to find where the pool
binds, and repeats the same settings with rbac-go as a host process to separate the pool from
the Docker path. Every setting uses 30000 requests per run and the median of 3 runs; full
numbers are in [REPORT.md](../scripts/loadtest/results/concurrency/REPORT.md).

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| container C20 | 3 | 5427 | 3.7 | 3.5 | 5.0 | 6.5 | 30.8 | 0 |
| container C50 | 3 | 5999 | 8.2 | 7.7 | 13.0 | 17.3 | 51.0 | 0 |
| container C100 | 3 | 5849 | 16.7 | 14.8 | 32.8 | 44.5 | 110.4 | 0 |
| native C20 | 3 | 12608 | 1.6 | 1.4 | 3.1 | 4.3 | 22.4 | 0 |
| native C50 | 3 | 12594 | 3.8 | 3.3 | 8.4 | 11.7 | 29.6 | 0 |
| native C100 | 3 | 12235 | 7.3 | 6.1 | 16.3 | 23.1 | 72.7 | 0 |

What it says:

* **The pool is not the limit at these concurrencies.** Throughput stays near 6000 req/s in
  the container from C50 to C100 while latency doubles. During a C100 run Postgres reported
  26 sessions for the `rbacgo` database: the 25 pooled connections plus the psql probe, with
  only 1 to 5 of them running a query at any sample. The other 20-plus connections sat idle.
  Raising `MaxOpenConns` would not have changed these numbers.
* **Latency at fixed throughput is queueing, not more work.** Little's law fits all three
  container rows: about 5400 to 6000 requests complete per second, and concurrency 20, 50 and
  100 just divide that rate into proportionally longer waits (p50 3.5, 7.7, 14.8 ms).
* **The container path caps at about half the native rate.** Native holds near 12500 req/s
  from C20 to C100, while the container holds near 6000. The DB pool, query and JSON work are
  identical in both, so the difference is the Docker Desktop network path, not the application.
  This is the same effect as the earlier p50 gap (3.6 ms in a container, 1.4 ms native).
* **The load generator is not the container's cap.** Two load-generator processes at C50
  each, run together against the container, produced 3014.9 and 3015.5 req/s, about the same
  6000 aggregate as one client at C100. The cap is on the server side. The native rows were
  not split across clients, so their flat 12500 could be either side.

Conclusion for sizing: keep the pool at 25 for this workload. The connection budget is
`replicas × 25` plus Django's workers × threads plus a reserve, and it has to stay under the
database's `max_connections`. See [Open items](#open-items) for the part that is not measured.

The individual settings are in [sweep-c20](../scripts/loadtest/results/sweep-c20/),
[sweep-c50](../scripts/loadtest/results/sweep-c50/), [sweep-c100](../scripts/loadtest/results/sweep-c100/),
[native-sweep-c20](../scripts/loadtest/results/native-sweep-c20/),
[native-sweep-c50](../scripts/loadtest/results/native-sweep-c50/) and
[native-sweep-c100](../scripts/loadtest/results/native-sweep-c100/). The combined report is in
[concurrency](../scripts/loadtest/results/concurrency/), which also records the connection
samples and the two-client test in [NOTES.md](../scripts/loadtest/results/concurrency/NOTES.md).

## Footprint

What CPU and memory the three serving paths needed while the load test ran. Measured
with [footprint.sh](../scripts/loadtest/footprint.sh), which samples `docker stats`
about once a second during the measured runs and wraps the load tool in
`/usr/bin/time -l`. Raw samples, time reports and the generated
[FOOTPRINT.md](../scripts/loadtest/results/footprint/FOOTPRINT.md) are committed.

Measurement conditions differ from the baseline on purpose: the request counts per run are
larger (12000, 30000 and 100000, sized so each run lasts long enough to sample), so this
stage's latency numbers are not compared with the baseline. Its `ENV.txt` records the same
Go commit as `go-pool` (`3abc329`, clean tree for the Go code).

Each figure is a mean or peak over the load window on one M1 Max, in one Docker Desktop VM
with 10 CPUs and 7.75 GiB. The two app containers share that VM with Postgres and Valkey.
Neither app had a CPU or memory limit set.

| Configuration | containers on the path | mean CPU (cores) | peak CPU (cores) | peak memory (MiB) | rps | CPU ms per request |
|---|---|---:|---:|---:|---:|---:|
| rbac-go (no cache) | rbac-go, Postgres | 2.76 | 2.94 | 407 | 5382 | 0.51 |
| Python + Valkey: Django, policy cache on | Django, Postgres, Valkey | 4.76 | 7.74 | 2552 | 876 | 5.43 |
| Python: Django, policy cache off | Django, Postgres | 5.00 | 6.49 | 2762 | 310 | 16.12 |

Column notes:

* **CPU** is summed over the containers on the path, per sample, so the peak is the peak of
  the sum. `docker stats` reports 100% as one core.
* **CPU ms per request** is mean path CPU in cores × 1000 ÷ rps. It is the figure that
  carries to another machine, because it does not depend on how many requests that machine
  manages at once.
* **Memory** is `docker stats` memory at its peak. The Go path is 387 MiB of Postgres plus
  about 20 MiB of rbac-go. The Python paths are about 2.1 to 2.3 GiB of Django (22
  processes) plus Postgres.

What it says:

* **Python costs about 10× the Go path per request, or about 30× without its cache**
  (5.43 ms vs 0.51 ms, and 16.12 ms with the policy cache off).
* **Django needs about 2.1 to 2.3 GiB** at this concurrency, against about 20 MiB for
  rbac-go. 22 processes at roughly 100 MiB each is the bulk of it. The container grows from
  about 300 MiB before load to its peak, and did not come back down once its workers had
  served requests.
* **The cache moves work from Postgres to Python.** Django's own CPU barely changes between
  the two Python rows (about 4 to 4.3 cores), but Postgres drops from about 1.0 to 0.3
  cores, and Valkey takes about 0.15. That is why the cached row is 2.8× faster while
  costing about a third of the CPU per request.
* **Valkey is small in memory (14 MiB) but not free in CPU**: about 0.15 cores at 876 req/s
  (15% in `docker stats` terms). Each cached read does a health-check ping plus the read.
* **The load generator is not the bottleneck at these rates**: 0.61 cores and 41 MiB at
  5382 req/s. It is still one Python process, so it may cap the highest rps figures; see
  [Open items](#open-items).

### Estimate for sizing

Derived from the CPU ms per request above, so it inherits its caveats. Not a capacity plan:
the measurement is one concurrency (20), one data shape, and no limits set on the
containers.

| Path | cores at 100 req/s | cores at 1000 req/s | memory to budget |
|---|---:|---:|---|
| rbac-go + Postgres | about 0.05 | about 0.5 | 512 MiB (Postgres is about 390) |
| Python + Valkey + Postgres | about 0.54 | about 5.4 | about 3 GiB |
| Python (cache off) + Postgres | about 1.6 | about 16 | about 3 GiB |

Read it as: Django costs an order of magnitude more in both CPU and memory at the same
request rate. On a 10-core node, the Go path leaves plenty of headroom where the Python
path would need most of the box and several GiB.

## Stage: multi-org realism

![rbac-go multi-org stage against same-host single-org rows](../scripts/loadtest/results/multi-org/report.svg)

Every stage above uses one org, one group and 100 users. Real koku traffic spans many orgs,
groups and principals, so this stage seeds a production-like volume of tenants and measures
the same endpoint against it ([COST-8626](https://redhat.atlassian.net/browse/COST-8626)).
Full numbers are in [REPORT.md](../scripts/loadtest/results/multi-org/REPORT.md); the fixture
counts, the isolation check, the query plan and the diagnostic runs are in
[NOTES.md](../scripts/loadtest/results/multi-org/NOTES.md).

### Method

* **Fixture**: **1000 orgs × 10 groups × 10 principals**, from
  [go_fixture.py](../scripts/loadtest/go_fixture.py), a deterministic generator of plain
  `INSERT` statements piped into the `rbacgo` Postgres database after `migrate` and `seed`. It
  yields 1001 tenants, 10,000 principals, 10,001 groups, 10,001 policies, 1,005 roles, 3,007
  access rows and 1,000 `resource_definitions` rows. Each principal is in one group; each org
  has one role bound to all its groups; the grants rotate with the org index so a cross-org
  leak would be visible. 2% of principals are inactive, and half of each org's principals are
  org admins, in the database column and in the identity header alike. The database is
  `ANALYZE`d after seeding, before any measurement.
* **Load mix**: [loadtest.py](../scripts/loadtest/loadtest.py) `--orgs` mode sends one identity
  per principal (10,000), each with its own `org_id` and `is_org_admin`; every request picks
  one uniformly at random. Half of the requests therefore take the plain tenant join and half
  also take the `admin_default` clause of `access.Query`. Same profile as the baseline:
  concurrency 20, 5000 requests per run, median of 3 runs.
* **Same-host comparison**: the earlier stages were recorded on an Apple M1 Max. This stage was
  recorded on a different machine (Linux x86_64, AMD Ryzen 7 PRO 7840HS, Docker with 6 CPUs),
  so comparing it with the `baseline` and `go-pool` rows would measure the hardware as much as
  the data shape. The comparison that carries the conclusion is therefore **same host, same
  session, same image**: [multi-org-stage.sh](../scripts/loadtest/multi-org-stage.sh) also
  measures the default single-org fixture and a one-org run of the same generator
  (`control`), and measures the control again after the multi-org run to rule out drift.
  The M1 rows stay in the report, labelled cross-host.
* **Prime pass**: before every run the tool sends one sequential request per identity. For
  10,000 identities that is about 15 seconds of sequential setup per run. It doubles as a correctness sweep: every
  identity answered 200 (`prime_errors` is 0 in every run file).

### Result

Same host, median of 3 runs, 5000 requests per run, concurrency 20. Latencies in ms.

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **multi-org 1000×10×10** | 3 | **3604** | **5.4** | **5.0** | **10.0** | **13.5** | **35.5** | 0 |
| control: one org, 10×10 (same generator) | 3 | 8864 | 2.1 | 1.7 | 4.5 | 12.0 | 22.2 | 0 |
| control re-run after multi-org (drift check) | 3 | 9403 | 2.0 | 1.5 | 4.3 | 11.3 | 16.2 | 0 |
| single-org default (1 org, 1 group, 100 users) | 3 | 8903 | 2.1 | 1.6 | 4.8 | 11.5 | 24.0 | 0 |

Cross-host context only (Apple M1 Max, Docker Desktop; the rows already shown above):

| System | runs | rps | mean ms | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| rbac-go base, `baseline/go` | 3 | 1029 | 18.9 | 11.6 | 42.0 | 52.5 | 86.8 | 0 |
| rbac-go go-pool, `go-pool/go` | 3 | 5438 | 3.6 | 3.6 | 4.8 | 5.6 | 16.1 | 0 |

The `Errors by kind` table in REPORT.md is all zeros for every row, so there is nothing to
attribute: no timeouts, no connection errors, no 4xx or 5xx. A second full run of the same
script reproduced the picture (multi-org 3832 req/s, control 9136 req/s).

### What the delta means

* **Correct under volume.** 305 identities spread over all 1000 orgs each saw exactly their own
  org's grants, org admins also saw `cost-management:*:*`, and inactive principals saw nothing
  ([verify.txt](../scripts/loadtest/results/multi-org/verify.txt)). No cross-org grant
  appeared.
* **About 2.5× less throughput and about 3× the median** at this concurrency, against both
  the single-org default and the one-org control: 3604 vs 8864 req/s, p50 5.0 vs 1.7 ms,
  p95 10.0 vs 4.5 ms. The control re-run, measured after the multi-org run, matches the first
  control, so the gap is not drift. The p99 barely moves (13.5 vs 12.0 ms) and nothing
  stalled: the worst single request was 35.5 ms.
* **The cause is table scans, not the pool.** `access.Query` joins through
  `group_principals.principal_id`, `policies.group_id` and `access.role_id`, and none of those
  columns has an index (see the `Schema` in [store.go](../internal/store/store.go)). With one
  org those tables hold a dozen rows and the sequential scans are free; with 1000 orgs every
  request scans all 10,000 memberships, 10,001 policies and 3,007 access rows. Postgres
  reported 0.31 ms of execution for one user's query on the one-org database and 2.7 ms on the
  multi-org one
  ([explain-multi-org.txt](../scripts/loadtest/results/multi-org/explain-multi-org.txt)). As a
  diagnostic on the scratch database, adding those three indexes brought the multi-org run back
  to the one-org numbers (8883 req/s, p50 1.7 ms, p95 3.9 ms, p99 11.4 ms; see
  [NOTES.md](../scripts/loadtest/results/multi-org/NOTES.md)). The recorded `go` runs keep the
  un-indexed schema — that is the before-picture the stage set out to measure — but the indexes
  are now part of the schema (`SchemaVersion` 2, added in this same change): the
  `diag-indexes` runs are the after-evidence. The cost grew with the total row count, not the
  caller's org size, which is why the fix is indexes and not more CPU.
* **The default single-org reference measures an empty answer.** Since COST-8231 the default
  fixture binds only `sources:*:*`, so `application=cost-management` returns `"data": []`. The
  populated control has the same latency, so the empty answer is not what makes the single-org
  rows fast, but it is why the control, not the default fixture, is the fair comparison for
  the volume effect.

### Which capacity claims remain valid

| Claim | Status after this stage |
|---|---|
| rbac-go answers correctly and keeps tenants apart at 1000 orgs | **New, holds.** Zero errors, every identity answered 200, sampled isolation check passed |
| The connection pool removed the tail (Finding 2) | **Holds.** The multi-org runs use the pool and show no errors or stalls. Pool occupancy on this shape was not sampled |
| No rbac-side cache is needed for on-prem rollout (resolution of 2026-11-19) | **Holds at C20, with a condition.** Multi-org p99 is 13.5 ms with no errors. The Mini-versus-Django ordering is not re-measured here: Django numbers exist only for the M1 host and one org |
| Throughput numbers (about 5400 req/s container, 12,500 native on the M1; 8.9k here, single-org) | **Holds for the indexed schema.** The recorded multi-org row (3.6k req/s) is the un-indexed before-picture; the diagnostic with the three join-column indexes matches one-org (8.9k req/s). The indexes ship in schema v2 |
| Footprint and sizing estimate (0.51 CPU ms per request, about 0.5 cores per 1000 req/s) | **Not valid for multi-tenant data.** Postgres does about 9× the query work per request here (0.31 → 2.7 ms planned execution) and the footprint was not re-measured on this shape |
| Latency at fixed throughput is queueing, container caps near half the native rate (Finding 7) | **Not re-tested.** Single-org, M1-specific |
| Absolute numbers from the M1 stages | **Host-specific.** The same-host single-org rows here are about 1.6× the M1 `go-pool` throughput, which is hardware, not a code change |

The rows to treat as ceilings for sizing are therefore the single-org ones with the host
caveat. The recorded multi-org row is the un-indexed before-picture; with the join-column
indexes now in the schema (v2), the diagnostic says a 1000-org database performs like a
one-org one.

## Reproduce

### Prerequisites

* Docker (any engine that supports user-defined bridge networks; Docker Desktop is fine).
* Python 3 (stdlib only; no packages to install).
* `curl`, `git`.
* Go 1.27 toolchain, for [native.sh](../scripts/loadtest/native.sh) and the tests.
* `psql` on the host, for the native Postgres row only.
* Network access: the scripts pull `postgres:18.1` and `valkey/valkey:8`, build the rbac-go
  image (`golang:1.27` base), and build the insights-rbac image (`registry.access.redhat.com`
  base).

### Layout assumed by the scripts

The scripts assume rbac-go is checked out inside the insights-rbac repository:
`insights-rbac/rbac-go/`. The Django image is built from the parent directory. Override with
`RBAC_GO_DIR` and `INSIGHTS_RBAC_DIR` if the layout differs.

### Run the baseline

```bash
scripts/loadtest/baseline.sh
```

This runs, in order:

1. [up-baseline.sh](../scripts/loadtest/up-baseline.sh): starts the Postgres and Valkey containers and sets `max_connections=300`.
2. [up-django.sh](../scripts/loadtest/up-django.sh) `off`, then the measurement for `django-nocache` (`RUNS` runs).
3. [up-django.sh](../scripts/loadtest/up-django.sh) `on`, then the measurement for `django-warm` (`RUNS` runs).
4. [up-go.sh](../scripts/loadtest/up-go.sh), then the measurement for `go` (`RUNS` runs).
5. [capture-env.sh](../scripts/loadtest/capture-env.sh): writes `ENV.txt`.
6. [report.py](../scripts/loadtest/report.py): writes `REPORT.md` and `report.svg`.

Add `REBUILD=1` to rebuild the rbac-go and Django images from the checkouts first.

The first Django migration on an empty Postgres took about 10 minutes when this was recorded.
Later runs reuse the database and take a few minutes in total.

### Measure a new rbac-go build as a stage

```bash
STAGE=go-pool scripts/loadtest/go-stage.sh
```

This rebuilds the rbac-go image from the checkout, runs `RUNS` measurements into
`results/<STAGE>/`, captures `ENV.txt`, and writes a report that includes the Django and base
rbac-go rows from `results/baseline/`. The stage name must not be `baseline`. It is recorded
in `ENV.txt`, so note the commit you measured before committing the results.

### Measure the multi-org stage

```bash
STAGE=multi-org scripts/loadtest/multi-org-stage.sh
```

Rebuilds the rbac-go image, then records in one session: the default single-org fixture
(`single-org`), a one-org run of the generated fixture (`control-1org`), the multi-org fixture
(`go`; 1000 × 10 × 10 by default, set `MULTI_ORGS`, `GROUPS_PER_ORG`, `PRINCIPALS_PER_ORG`,
`ADMIN_FRACTION` to change it), and the control again (`order-check`). It runs
[go_fixture.py](../scripts/loadtest/go_fixture.py) `verify` on a sample of identities and
fails if any sees another org's grants, writes `ENV.txt`, and renders a report with the
same-host rows first and the `baseline/go` and `go-pool/go` rows as labelled cross-host
context. `CONTROL_1ORG=0` skips the control runs. `REPORT_ONLY=1` re-renders the report from
runs already recorded. Set `INSIGHTS_RBAC_DIR` to an insights-rbac checkout so `ENV.txt`
names its commit. Expect a few minutes: each multi-org run primes 10,000 identities
sequentially (about 15 seconds).

### Measure the footprint

```bash
STAGE=footprint scripts/loadtest/footprint.sh
```

Same order as [baseline.sh](../scripts/loadtest/baseline.sh), plus a `docker stats` sampler and `/usr/bin/time -l` around
each load run. Request counts per run are raised (12000, 30000, 100000) so that each run
lasts long enough to sample; see [Footprint](#footprint).

### Run the native reference rows

```bash
NATIVE_PG_ADMIN_DSN='postgres://me@127.0.0.1:55432/postgres?sslmode=disable' \
NATIVE_PG_DSN='postgres://me@127.0.0.1:55432/rbacgo_native?sslmode=disable' \
  scripts/loadtest/native.sh
```

Leave the two variables unset to measure SQLite only. Set `STAGE=native-pool` to write into
`results/native-pool/` instead of `results/native/`. The script builds the rbac-go binary,
starts it as a host process on a local port, measures it, and stops it. The Postgres database
`rbacgo_native` is dropped and recreated.

### Run the concurrency sweep

```bash
for c in 20 50 100; do
  STAGE=sweep-c$c CONCURRENCY=$c REQUESTS=30000 scripts/loadtest/go-stage.sh
  STAGE=native-sweep-c$c CONCURRENCY=$c REQUESTS=30000 \
  NATIVE_PG_ADMIN_DSN='postgres://me@127.0.0.1:55432/postgres?sslmode=disable' \
  NATIVE_PG_DSN='postgres://me@127.0.0.1:55432/rbacgo_native?sslmode=disable' \
    scripts/loadtest/native.sh
done
```

Then combine the settings into one report, using `STAGE/LABEL` groups:

```bash
python3 scripts/loadtest/report.py --results-dir scripts/loadtest/results/concurrency \
  --group 'sweep-c20/go=container C20' --group 'sweep-c50/go=container C50' \
  --group 'sweep-c100/go=container C100' \
  --group 'native-sweep-c20/native-pg=native C20' \
  --group 'native-sweep-c50/native-pg=native C50' \
  --group 'native-sweep-c100/native-pg=native C100'
```

Run the settings one at a time. Two load runs started together compete for the host and
invalidate the numbers.

### Other entry points

| Command | Use |
|---|---|
| `scripts/loadtest/measure.sh <label> <port> <api-prefix>` | Measure one running configuration `RUNS` times |
| `scripts/loadtest/teardown.sh [--all]` | Remove the app containers; `--all` also removes Postgres and Valkey |
| `STAGE=<name> scripts/loadtest/...` | Write results to `results/<name>/` instead of `results/baseline/` |

### What each script does

| Script | Does |
|---|---|
| [env.sh](../scripts/loadtest/env.sh) | Shared settings, the probe identity, and helpers. Sourced by every other script |
| [baseline.sh](../scripts/loadtest/baseline.sh) | Runs the full baseline in the order above |
| [go-stage.sh](../scripts/loadtest/go-stage.sh) | Rebuilds and measures rbac-go as a named stage, then reports it against the baseline |
| [footprint.sh](../scripts/loadtest/footprint.sh) | Measures the same three configurations with container CPU/memory sampling and the load generator's own time report |
| [footprint_report.py](../scripts/loadtest/footprint_report.py) | Writes `FOOTPRINT.md` from the samples and time reports |
| [up-baseline.sh](../scripts/loadtest/up-baseline.sh) | Postgres and Valkey containers; sets `max_connections` (stops app containers first, because `ALTER SYSTEM` needs a free connection) |
| [up-django.sh](../scripts/loadtest/up-django.sh) | Django image, migrate, [django_fixture.py](../scripts/loadtest/django_fixture.py), container with `ACCESS_CACHE_ENABLED` set by `on` or `off` |
| [up-go.sh](../scripts/loadtest/up-go.sh) | rbac-go image; drops and recreates the `rbacgo` database; migrate, seed, then bootstrap (one org) or the generated multi-org fixture plus `ANALYZE`; container |
| [multi-org-stage.sh](../scripts/loadtest/multi-org-stage.sh) | The multi-org stage: single-org reference, one-org control, multi-org run, order check, isolation check, report |
| [go_fixture.py](../scripts/loadtest/go_fixture.py) | Deterministic multi-org SQL generator (`sql`), the identity rules the load generator shares, and the isolation check (`verify`) |
| [measure.sh](../scripts/loadtest/measure.sh) | Thin wrapper around `measure_config` in [env.sh](../scripts/loadtest/env.sh) |
| [loadtest.py](../scripts/loadtest/loadtest.py) | The load generator (stdlib only) |
| [test_loadtest.py](../scripts/loadtest/test_loadtest.py) | Stub-server tests for the error taxonomy and the report breakdown, plus the multi-org header mode, the fixture generator (loaded into SQLite with the real schema) and the isolation check (`python3 scripts/loadtest/test_loadtest.py`) |
| [capture-env.sh](../scripts/loadtest/capture-env.sh) | Writes `ENV.txt`: commits and uncommitted changes, image IDs, server versions, host |
| [report.py](../scripts/loadtest/report.py) | Writes `REPORT.md` and `report.svg`; `--group STAGE/LABEL=TITLE` reads another stage |
| [native.sh](../scripts/loadtest/native.sh) | Native reference rows |
| [teardown.sh](../scripts/loadtest/teardown.sh) | Removes containers |

### Settings

Set these in the environment to override the defaults in [env.sh](../scripts/loadtest/env.sh):

| Variable | Default | Meaning |
|---|---|---|
| `RUNS` | 3 | Measured runs per configuration |
| `REQUESTS` | 5000 | Measured requests per run (after a prime pass and 200 warmup requests) |
| `CONCURRENCY` | 20 | Concurrent threads, each with one keep-alive connection |
| `USER_COUNT` | 100 | Users `loaduser-0` .. `loaduser-(N-1)` in one group |
| `ORG_ID`, `ACCOUNT` | `100001`, `1111111` | Tenant the users belong to; in the generated fixture `ORG_ID` is the first org id |
| `ORG_COUNT` | 1 | Orgs to seed. `1` keeps the single-org `bootstrap` fixture; above `1` selects the generated fixture |
| `GROUPS_PER_ORG`, `PRINCIPALS_PER_ORG` | 10, 10 | Groups and principals in each generated org |
| `ADMIN_FRACTION` | 0.5 | Fraction of each generated org's principals that are org admins (database column and identity header) |
| `FIXTURE` | `bootstrap` if `ORG_COUNT` is 1, else `generated` | Force a fixture; `generated` with `ORG_COUNT=1` is the control |
| `PG_MAX_CONNECTIONS` | 300 | Postgres `max_connections` for the baseline database |
| `PG_PORT`, `VALKEY_PORT`, `DJANGO_PORT`, `GO_PORT` | 15433, 16379, 18092, 18093 | Host ports |
| `RBAC_GO_DIR`, `INSIGHTS_RBAC_DIR` | derived from the script location | Checkout locations |
| `STAGE` | `baseline` | Results subdirectory under `results/` |

The pool sizes are constants in [store.go](../internal/store/store.go), not environment
settings. Changing them means a rebuild and a new stage.

## Setup

| Component | Version | Runs as | Notes |
|---|---|---|---|
| rbac-go, base | commit `0356acd`, image `rbac-go:loadtest` | container, port 18093 | [Dockerfile](../Dockerfile); migrates on start |
| rbac-go, go-pool | commit `d2c78c4`, image `rbac-go:loadtest` | container, port 18093 | same, plus the pool settings |
| insights-rbac (Django) | commit `aa7fd4b`, image `rbac-django-baseline` | container, port 18092 | gunicorn from the image; `CONN_MAX_AGE=60` per [settings.py](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/rbac/settings.py) |
| Postgres | `postgres:18.1` (server 18.1) | container `rbac-baseline-db`, port 15433 | `max_connections = 300` |
| Valkey | `valkey/valkey:8` (server 8.1.6) | container `rbac-baseline-redis`, port 16379 | Django access cache uses DB 1 |

Host: Apple M1 Max, 10 logical CPUs, macOS (Darwin arm64), Docker server 29.4.0, for every
stage except [multi-org](#stage-multi-org-realism), which was recorded on Linux x86_64 (AMD
Ryzen 7 PRO 7840HS, Docker 29.9.2 with 6 CPUs) together with its own single-org rows. Each
stage's full record is in its `ENV.txt`, which also lists the tracked files that were
uncommitted when the stage ran.

Postgres, Valkey, rbac-go, and Django share a user-defined bridge network
(`LOADTEST_NETWORK`, default `rbac-loadtest`). App containers reach the database and
cache by **container DNS** on internal ports (`PG_NET_HOST:5432`, `VALKEY_NET_HOST:6379`;
defaults are the Postgres/Valkey container names). The load generator still runs on the
host and hits the **published** localhost ports (`PG_PORT`, `VALKEY_PORT`, `DJANGO_PORT`,
`GO_PORT`). There is no `host.docker.internal` hop on the app→DB path.

### Data

Org `100001`, account `1111111`, 100 users `loaduser-0` .. `loaduser-99`, all in one group
with a `cost-management:*:*` grant.

* rbac-go: `migrate`, `seed`, `bootstrap --org 100001 --account 1111111 --users …`.
* Django: `migrate`, then [django_fixture.py](../scripts/loadtest/django_fixture.py)
  creates the same tenant, users, group, role and grant.

The multi-org stage replaces this with a generated fixture; see
[Stage: multi-org realism](#stage-multi-org-realism).

### Load profile

`GET <prefix>/access/?application=cost-management&limit=100` with a per-user
`X-Rh-Identity` header. The Django prefix is `/api/v1`; the rbac-go prefix is `/api/rbac/v1`.

1. One sequential prime request per user, excluded from the stats. This makes the first
   measured request for each user a cache hit when the cache is on.
2. 200 warmup requests, excluded.
3. The measured requests: each picks a user uniformly at random, seeded per thread.

### What the two Django modes change

`ACCESS_CACHE_ENABLED` controls the per-principal access policy cache in
[cache.py](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/cache.py)
and [access/view.py](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/access/view.py).
The tenant and principal caches stay on in both modes. The "policy cache off" row therefore
still has Valkey round trips for tenant and principal lookups. It does not measure a Django
with no Redis at all.

## Measurement method

[loadtest.py](../scripts/loadtest/loadtest.py) writes one JSON file per run:

* `rps`: successful requests divided by wall-clock elapsed time.
* `mean_ms`, `p50_ms`, `p95_ms`, `p99_ms`, `max_ms`: over successful (200) responses.
* `errors`: the grand total of failed requests (non-200 responses plus client-side
  exceptions). It always equals the sum of `errors_by_kind`, and older result files carry only
  this field.
* `prime_errors`: failures in the sequential prime pass (one request per identity), which is
  excluded from the stats above. Only newer result files have it; any non-zero value is also
  warned about on stderr.
* `errors_by_status`: failed responses by HTTP status, for example `{"500": 2, "503": 1}`.
  Empty when no failure had a status. A response whose headers arrived but whose
  body read failed keeps its status here while counting as the body-read failure
  kind below, so the status total can be smaller than `errors`.
* `errors_by_kind`: every failure in exactly one bucket. All five keys are always present:

  | Kind | Means | Typical cause |
  |---|---|---|
  | `timeout` | A blocking socket operation (connect or read) exceeded `--timeout` | Server stall, exhausted pool, overload (Finding 3) |
  | `connection_error` | Connection refused, reset, or closed without a response | Server down or restarting, dropped keep-alive |
  | `http_4xx` | Non-200 status below 500 | Wrong fixture or identity (401, 404), throttling (429) |
  | `http_5xx` | Status 500 or above | 503 is a store the server could not reach or that timed out (retryable); 500 is an unexpected server error |
  | `client_exception` | Any other client-side exception | Malformed response, bug in the harness |

`--timeout` (seconds, default 30) is the per-socket-operation timeout: it bounds
each blocking connect or read, not the total request duration. A server that
sends body bytes slowly enough can therefore complete a response that outlives
`--timeout` without being counted as a timeout. Lower the value to make a silent
stall visible quickly instead of waiting 30 s per request. Because each worker
reuses one keep-alive connection, a timed-out request closes that connection and
the worker opens a fresh one for the next request.

How to read it: a run with `errors > 0` is not comparable on latency alone. Check
`errors_by_kind` first. `timeout` or `connection_error` means the server stopped answering
(look at server logs and Postgres connections); `http_5xx` with `503` in `errors_by_status`
means the store was unreachable; `500` means a server bug; `http_4xx` usually means the fixture
or identity is wrong, not the server.

[report.py](../scripts/loadtest/report.py) takes the median of the runs for each latency and
throughput value, the worst max, and the sum of errors. Medians are used because single runs
of the container configurations vary. `REPORT.md` also has an "Errors by kind" table: the
five kinds summed across a configuration's runs, plus the HTTP statuses seen. Results that
predate the breakdown show zeros there, so a zero row on an old run means "not recorded", not
"verified clean"; use the `errors` column for those.

The harness itself is tested without a server: `python3 scripts/loadtest/test_loadtest.py`
starts a stub HTTP server that returns 500, 503 and 429, stalls past `--timeout`, closes the
connection abruptly, and sends garbage, then checks the saved JSON. It needs no Docker and is
outside the product coverage gate.

## Findings

1. **The Django cache is worth about 2.8× on median latency and throughput.** Without it
   (53.5 ms, 325 req/s) Django is well behind rbac-go on every metric. With it (18.9 ms,
   890 req/s) it has the best p95 and p99 in the baseline. The cache hits were verified during
   setup: a repeated identical request logged no policy write, and the Valkey
   `rbac::policy::*` keys were present after a run. The footprint section also shows what the
   cache buys in resources: Postgres drops from about 1.0 to 0.3 cores, while Django's own CPU
   stays about the same.

2. **The rbac-go tail was connection churn, and the pool fixes it (verified).** Before the
   change, rbac-go ran `database/sql` with its defaults, which keep only two idle connections.
   At concurrency 20 each burst closed and reopened connections. With the pool sized
   ([store.go](../internal/store/store.go), commit `d2c78c4`):
   * container: p95 42.0 → 4.8 ms, p99 52.5 → 5.6 ms, throughput 1029 → 5438 req/s;
   * native Postgres: p95 23.9 → 3.2 ms, throughput 2729 → 12516 req/s;
   * native SQLite control: unchanged within noise (p95 9.7 → 10.1 ms).
   Django keeps its connections across requests (`CONN_MAX_AGE=60`), which the pool now matches
   between the two.

3. **The earlier container stalls are not seen with the pool.** In an earlier session, two of
   three rbac-go container runs each held one request for about 20–30 s (one counted as an
   error, the tool's 30 s socket timeout, inferred from the elapsed time). Those runs used the
   base build. Neither the baseline runs nor the three go-pool runs showed a stall (worst max
   86.8 and 16.1 ms). Three runs per setting cannot rule out intermittent stalls, so keep
   reading the max and elapsed columns in every stage.

4. **Django needs `max_connections` raised for this workload.** At the default of 100, 51 of
   2000 requests returned 500 with `too many clients already`. Each gunicorn worker thread
   holds its own persistent connection, so the connection budget has to cover workers ×
   threads. The benchmark sets 300 on the test database so the run measures the request path,
   not connection exhaustion. On-prem sizing should use the same arithmetic.

5. **Single slow requests on Django.** Three Django runs had a worst request of 0.7 to 0.8 s:
   warm run 1 (738.7 ms) and no-cache runs 1 and 2 (788.5 ms and 782.4 ms). The other Django
   runs peak at 157 ms or below. The cause is not established. Candidates are gunicorn workers
   opening their first database connections under load. The max column shows the worst run, so
   these are visible in the table.
   **Resolution (2026-11-19):** Django comparison only; not a Mini implementation ticket.
   Investigate only if needed for rollout messaging.

6. **Earlier numbers were invalid and were replaced.** The first version of the tool walked the
   user list in lockstep, so all 20 threads hit the same user at once. That caused a cache
   stampede on each user's first request. The first Django run (377 req/s, mean 53 ms) was an
   artifact of it. The tool now picks users at random per thread and primes each user once.
   Every number in this document comes from the fixed tool.

7. **The pool does not bind up to concurrency 100; the container path caps near 6000 req/s.**
   At C100 Postgres had 25 idle pooled connections and 1 to 5 active queries per sample, and
   throughput was the same as C50 with proportionally higher latency. Native rbac-go held near
   12500 req/s over C20 to C100, about twice the container rate. Two clients at C50 did not
   raise the container total, so the container cap is server-side. Details in the
   [concurrency sweep](#concurrency-sweep-where-the-pool-stops-mattering).

## Open items

* **On-prem connection budget**: each rbac-go process can hold up to 25 Postgres connections.
  The sum over replicas, plus Django's workers × threads, has to stay under `max_connections`.
  The [concurrency sweep](#concurrency-sweep-where-the-pool-stops-mattering) shows 25 is
  enough for this workload. Arithmetic vs operator defaults (2026-11-18): default **1**
  RBAC API replica → ≤25 conns; go backend has no worker; at ≥4 replicas Mini alone can
  fill a shared Postgres with default `max_connections=100` (instance-wide, shared with
  koku).
  **Resolved in [COST-8622](https://redhat.atlassian.net/browse/COST-8622):** the formula
  `spec.rbac.api.replicas × 25` and the replica table are in
  [OPERATOR-SWAP.md](OPERATOR-SWAP.md#postgres-connection-budget-cost-8622). A CRC run with
  3 `rbac-api` replicas against a shared `max_connections=100` Postgres measured 75
  `costonprem_rbac` sessions (25 per replica) under `GET /access/` load, 83 client
  backends instance-wide, no `too many connections` errors
  ([evidence and pool-tunability recommendation](notes/COST-8622-pool-tunability.md)).
  The pool stays fixed at 25.
* ~~**Profile the remaining cost**: the container p50 is 3.5 ms at C20 and the native Postgres
  p50 is 1.4 ms. The query plan and the JSON encoding are the next things to look at, but no
  profile has been taken. The sweep suggests the gap is at least partly the container network
  path, not the query.~~
  **Resolved in [COST-8623](https://redhat.atlassian.net/browse/COST-8623):** re-measured at
  C20 on the shared-bridge harness (Linux x86_64, Ryzen 7 PRO 7840HS, Docker 6 CPUs, same host
  and session for both rows, median of 3 runs): container p50 1.56 ms vs native Postgres on
  localhost 1.29 ms, a gap of about 0.27 ms, not 2 ms. The 3.5 ms vs 1.4 ms figures are the
  M1 / Docker Desktop rows that predate the bridge network. The remaining gap is the
  application-to-Postgres round trip over the bridge (two per request, about 0.13 ms each);
  the query plan (about 0.07 ms planned execution, identical in both) and the JSON encode
  (about 0.01 ms) contribute almost nothing. No product change is warranted.
* **Re-measure after shared-bridge harness** (B3 done in scripts): Postgres, Valkey, and both
  apps now share `LOADTEST_NETWORK` and use container DNS instead of
  `host.docker.internal`. Re-run C20–C100 (and optionally the go-pool stage) so the
  published numbers reflect the new path; older ENV/REPORT rows still describe the
  Desktop VM hop.
  **Resolution (2026-11-19):** Self-serve harness PR done —
  [project-koku/rbac-mini#4](https://github.com/project-koku/rbac-mini/pull/4) (bridge
  network; no Jira). Re-measure stages still needed for updated numbers.
* ~~**Record error kinds** in [loadtest.py](../scripts/loadtest/loadtest.py) (status code or exception class), so a stall like
  Finding 3 can be attributed without inference.~~
  **Done in [COST-8624](https://redhat.atlassian.net/browse/COST-8624):** `errors_by_status`,
  `errors_by_kind` and `--timeout`; see [Measurement method](#measurement-method). The
  recorded baseline predates this and was not re-run.
* **Load generator headroom**: at C100 the client used 0.67 cores in one Python process, and
  two clients at C50 did not push the container past its single-client cap, so the container
  numbers are server-bound. The native rows were not split across clients, so their flat
  12500 req/s may still be a client limit; run the native rows from two clients to check.
  **Resolution (2026-11-19):** Optional measurement only; no Jira (capacity already far above need).
* ~~**Footprint with limits**: this measured no container CPU or memory limits. The per-process
  view for Django (22 processes, about 2.1 GiB) vs rbac-go (~20 MiB) is the input for a
  Kubernetes request and limit, and that has not been translated yet.~~
  **Resolved in [COST-8625](https://redhat.atlassian.net/browse/COST-8625):** the operator's
  `rbac-api` container defaults to a `64Mi` memory request / `128Mi` limit for `backend: go`
  (from the ~20 MiB peak, in the 50–100 MiB band); Django keeps `512Mi`/`1Gi`;
  `spec.rbac.api.resources` still overrides. Basis, band and override example:
  [OPERATOR-SWAP.md](OPERATOR-SWAP.md#rbac-api-resource-sizing-cost-8625).
* ~~**More data shapes**: one org, one group, one role here. Real koku traffic spans many orgs,
  groups and principals.~~
  **Done in [COST-8626](https://redhat.atlassian.net/browse/COST-8626):** 1000 orgs × 10 groups ×
  10 principals measured against same-host single-org rows; see
  [Stage: multi-org realism](#stage-multi-org-realism). Correct and isolated; the ~2.5×
  throughput loss it exposed was fixed by the join-column indexes in the same change
  (schema v2).
* ~~**Index the access-query join columns** (follow-up from the multi-org stage): add indexes on
  `group_principals(principal_id)`, `policies(group_id)` and `access(role_id)`, then re-run
  [multi-org-stage.sh](../scripts/loadtest/multi-org-stage.sh) as a before/after stage.~~
  **Done in [COST-8626](https://redhat.atlassian.net/browse/COST-8626) (same change, schema
  v2):** the three indexes are in the `Schema` in [store.go](../internal/store/store.go); the
  diagnostic runs recovered the one-org numbers (8883 vs 3604 req/s; see
  [NOTES.md](../scripts/loadtest/results/multi-org/NOTES.md)). A full re-record of the stage on
  the indexed schema is optional future work; no Jira.
* **Django log error** (mitigated in harness): `Role seeding failed`
  (`ValueError: badly formed hexadecimal UUID`) came from empty `SYSTEM_*_ROLE_UUID` env
  vars at container start. [env.sh](../scripts/loadtest/env.sh) now sets the same placeholder
  UUIDs as the operator. The measurement still does not depend on those seeds (the fixture
  creates its own role and grant).
  **Resolution (2026-11-19):** Don't need Jira — optional harness UUID fix included in
  B3 / [PR #4](https://github.com/project-koku/rbac-mini/pull/4). Mini Go path unaffected.

## Artifacts

Per stage, under [scripts/loadtest/results/](../scripts/loadtest/results/):

| Stage | Content |
|---|---|
| [baseline](../scripts/loadtest/results/baseline/) | Django cache on, Django cache off, rbac-go base; three runs each |
| [go-pool](../scripts/loadtest/results/go-pool/) | rbac-go with the pool; three runs, plus the baseline rows for comparison |
| [native](../scripts/loadtest/results/native/) | rbac-go as a host process, before the pool; SQLite and Postgres |
| [native-pool](../scripts/loadtest/results/native-pool/) | the same, after the pool; SQLite is the control |
| [sweep-c20](../scripts/loadtest/results/sweep-c20/), [sweep-c50](../scripts/loadtest/results/sweep-c50/), [sweep-c100](../scripts/loadtest/results/sweep-c100/) | container at concurrency 20, 50 and 100 |
| [native-sweep-c20](../scripts/loadtest/results/native-sweep-c20/), [native-sweep-c50](../scripts/loadtest/results/native-sweep-c50/), [native-sweep-c100](../scripts/loadtest/results/native-sweep-c100/) | the same settings as a host process |
| [concurrency](../scripts/loadtest/results/concurrency/) | the combined sweep report and chart; no runs of its own |
| [multi-org](../scripts/loadtest/results/multi-org/) | the multi-org stage: `go` (1000 × 10 × 10), same-host `single-org`, `control-1org` and `order-check` runs, [REPORT.md](../scripts/loadtest/results/multi-org/REPORT.md), [NOTES.md](../scripts/loadtest/results/multi-org/NOTES.md), the isolation check, the query plan and the diagnostic index runs |
| [footprint](../scripts/loadtest/results/footprint/) | the three configurations with CPU/memory sampling, run JSON, time reports and [FOOTPRINT.md](../scripts/loadtest/results/footprint/FOOTPRINT.md) |

Each directory holds:

| File | Content |
|---|---|
| `<label>-<n>.json` | One run: the load tool's output |
| `ENV.txt` | Commits (with uncommitted changes listed), image IDs, server versions, host, load profile |
| `REPORT.md` | Medians table and per-run table |
| `report.svg` | The chart embedded in this document (where a stage has one) |
| `<label>-server.log` | Native stages only: rbac-go server log |
