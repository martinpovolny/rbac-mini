# multi-org stage notes (COST-8626)

Read with [REPORT.md](REPORT.md) and [ENV.txt](ENV.txt). Method, interpretation and the list of
capacity claims that still hold are in
[doc/LOADTEST.md](../../../../doc/LOADTEST.md#stage-multi-org-realism).

## What was recorded

One session on one host (Linux x86_64, AMD Ryzen 7 PRO 7840HS, Docker 29.9.2 with 6 CPUs), one
rbac-go image built from the checkout named in `ENV.txt`, one Postgres 18.1 container. Every
configuration gets a freshly dropped and recreated `rbacgo` database, then 3 runs of 5000
requests at concurrency 20 (the same profile as `baseline` and `go-pool`), in this order:

| Label | Fixture | Notes |
|---|---|---|
| `single-org-N.json` | default: `rbac-go bootstrap`, 1 org, 1 group, 100 users | same-host reference |
| `control-1org-N.json` | `go_fixture.py`, 1 org x 10 groups x 10 principals | same generator and grants as multi-org, one tenant |
| `go-N.json` | `go_fixture.py`, 1000 orgs x 10 groups x 10 principals, 50% org admins | the stage; `ANALYZE` before measuring |
| `order-check-N.json` | the `control-1org` configuration again, after the multi-org run | drift check |

`REPORT.md` shows the four same-host rows first, then the historical `baseline/go` and
`go-pool/go` rows as cross-host context (Apple M1 Max, Docker Desktop).

A second full run of the final script into a scratch stage (not committed) reproduced the
picture: multi-org 3832 req/s, p50 4.7 ms, p95 9.2 ms, p99 12.4 ms against control 9136 req/s,
p50 1.5 ms, p95 4.5 ms, p99 11.4 ms.

## Fixture (`fixture-counts.txt`)

1001 tenants (1000 orgs + `public`), 10000 principals, 10001 groups, 10000 memberships
(each principal in exactly one group), 10001 policies, 10002 policy_roles, 1005 roles,
3007 access rows, 1000 resource_definitions (the first of each role's three access rows, about
a third), 200 inactive principals (2%), 5000 org admins. The extra rows beyond the per-org ones
come from `rbac-go seed` (public tenant, permission catalog, "Default admin access").

## Checks that ran

* **Prime pass.** Each run sends one sequential request per identity (10000 for multi-org)
  before the measured requests. Every prime request answered 200: `prime_errors` is 0 in every
  `go-N.json`.
* **Tenant isolation** (`verify.txt`). `go_fixture.py verify` sent 305 identities spread across
  all 1000 orgs (admins, non-admins and inactive principals) and compared each answer with the
  fixture model: each user saw exactly its own org's three permissions, org admins also saw
  `cost-management:*:*` from the public "Default admin access" group, inactive principals saw
  nothing. No cross-org grant appeared. The grants rotate with the org index, so a leak would
  have shown as a foreign permission.
* **Errors.** All runs: 0 errors of every kind (`Errors by kind` table in `REPORT.md`).

## Response shapes (`access-sample-*.json`)

* `access-sample-single-org.json`: **`"data": []`**. The default fixture binds only
  `Sources administrator` (`sources:*:*`, COST-8231), so `application=cost-management` returns
  an empty list for a non-admin user. The single-org row measures a query that joins down to
  zero permissions. Older single-org rows (`baseline`, `go-pool`) were recorded before that
  change and returned `cost-management:*:*`.
* `access-sample-control-1org.json`, `access-sample-go-nonadmin.json`: 3 permissions, one with
  an `attributeFilter`.
* `access-sample-go-admin.json`: the same 3 plus `cost-management:*:*`.

That the empty single-org response and the populated control response have the same latency
(8903 vs 8864 req/s) is why `control-1org` is the fair comparison for the volume effect.

## Why multi-org is slower (diagnosis, not a fix)

`explain-multi-org.txt` is `EXPLAIN (ANALYZE, BUFFERS)` of the `access.Query` join for one
non-admin user on the multi-org database (5th execution, after `ANALYZE`). The lookups the
query needs but has no index for turn into sequential scans of whole tables:

| Table | Join column without an index | Rows scanned per request (multi-org) |
|---|---|---:|
| `group_principals` | `principal_id` (the primary key leads with `group_id`) | 10000 |
| `policies` | `group_id` | 10001 |
| `access` | `role_id` | 3007 |

Planner execution time for that one query: **0.31 ms on the one-org database, 2.66 to 2.82 ms
on the multi-org database**. With one org those tables hold about a dozen rows, so the scans
cost nothing; with 1000 orgs each request reads every membership, policy and access row. The cost
is proportional to the total row count, not to the size of the caller's org.

Diagnostic (not a product change, and not part of `REPORT.md`): on the scratch database, add
the three missing indexes, `ANALYZE`, and measure the same profile, then drop them again:

```sql
CREATE INDEX diag_gp_principal ON group_principals(principal_id);
CREATE INDEX diag_pol_group ON policies(group_id);
CREATE INDEX diag_access_role ON access(role_id);
ANALYZE;
-- STAGE=multi-org ORG_COUNT=1000 scripts/loadtest/measure.sh diag-indexes 18093 /api/rbac/v1
-- DROP INDEX diag_gp_principal, diag_pol_group, diag_access_role;
```

| Configuration (same host, same session) | rps | p50 ms | p95 ms | p99 ms | max ms (worst run) | errors |
|---|---:|---:|---:|---:|---:|---:|
| multi-org, schema as migrated (`go-N.json`) | 3604 | 5.0 | 10.0 | 13.5 | 35.5 | 0 |
| multi-org + the 3 indexes (`diag-indexes-N.json`) | 8883 | 1.7 | 3.9 | 11.4 | 16.0 | 0 |
| control, 1 org (`control-1org-N.json`) | 8864 | 1.7 | 4.5 | 12.0 | 22.2 | 0 |

With the indexes, the 1000-org database matches the one-org database (planner execution time
0.43 ms). The indexes are not added to `internal/store`: this ticket measures and documents;
the schema change is a follow-up with its own before/after stage.

Update (2026-11-30, same change): the three indexes are now part of the schema
(`SchemaVersion` 2 in [store.go](../../../../internal/store/store.go)); the
`diag-indexes-N.json` runs above are the after-evidence. The committed `go-N.json` rows keep
the un-indexed schema — that is the before-picture the stage recorded.

## Not measured

* CPU and memory per request on the multi-org shape (no `footprint.sh` run); Postgres' share
  rises with the sequential scans.
* Higher concurrency (C50, C100) and `pg_stat_activity` samples on this shape.
* Django on this shape (out of scope; the Django fixture stays single-org).
* The new files `go_fixture.py` and `multi-org-stage.sh` are untracked when `ENV.txt` was
  captured, so its "uncommitted tracked changes" list does not name them.
