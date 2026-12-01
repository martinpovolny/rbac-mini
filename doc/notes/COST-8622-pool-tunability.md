# COST-8622: Postgres connection budget — lab evidence and pool-tunability recommendation

Guidance for operators lives in
[OPERATOR-SWAP.md § Postgres connection budget](../OPERATOR-SWAP.md#postgres-connection-budget-cost-8622).
This note records the evidence behind it and answers whether the pool size
should be configurable.

## Decision

**Stay fixed, docs-only.** `MaxOpenConns = MaxIdleConns = 25` remains a
compile-time constant in [store.go](../../internal/store/store.go). No
follow-up Jira is opened now; open one only if a trigger below fires.

## Should pool size be CR-configurable?

**Doable end to end: yes**, but it is a three-part change, which is why it is
not in this PR:

1. Mini: read a setting (for example `RBAC_DB_MAX_OPEN_CONNS`, or a
   `serve --db-max-open-conns` flag) in `store.OpenPostgres`, validate it
   (`≥ 1`, keep `MaxIdleConns` equal to it), default to 25. Needs
   `internal/store` tests (and `make test-postgres`) because it changes
   `TestOpenPostgresSizesPool`'s subject.
2. Operator API: a new optional CR field (below) plus CRD/bundle regeneration.
3. Operator builder: `RBACAPIDeployment` sets the env var only for
   `backend: go`; the pinned `RBAC_MINI_REF` must include the Mini change
   (customers get it only on an operator upgrade).

**Standard operator practice: partly.** Exposing an application's connection
pool as a CR field is common. But `ProfileResources` /
`ProfileReplicas` in the operator are the wrong home: they pick Kubernetes
requests, limits and replica counts per sizing tier (`small`, `medium`,
`large`) with an explicit-spec override. A pool size is an application setting,
and a profile default would couple the sizing tier to a database limit that
the operator cannot see (BYOI Postgres `max_connections` is not known to the
operator, so it cannot validate `replicas × pool` either).

**Pattern, if it is ever built:** a dedicated optional field
`spec.rbac.api.maxDBConnections` (`*int32`, `Minimum=1`, unset → Mini default
25, ignored for `backend: django`), wired to the env var above. Not
`spec.rbac.api.resources`, and not a profile-table entry. `RBACComponentSpec` is
shared with the worker, which has no Mini equivalent, so the field belongs on
the API spec rather than the shared struct (or the struct gets a go-only
sub-struct).

**Why not now:**

* `spec.rbac.api.replicas` is the real lever and the formula
  `replicas × 25` already answers the sizing question. One replica sustained
  about 5000 req/s in the lab with 25 sessions, of which only 1–5 were
  running a query at a time ([LOADTEST.md](../LOADTEST.md#concurrency-sweep-where-the-pool-stops-mattering)).
  The default install (1 replica, 25% of 100) has no problem to solve.
* Lowering the pool has no measurement behind it. The sweep shows the pool is
  not the throughput limit, but nothing measures tail latency or burst
  behavior with a smaller pool. Do not lower 25 without that evidence.
* A tunable that is wrong (too small) fails silently as latency; a fixed 25
  fails loudly and is documented. Replica count is already visible in the CR.

**Triggers to open a follow-up** (state the ticket then, not now):

* A customer needs 3 or more RBAC replicas on a Postgres whose
  `max_connections` cannot be raised and has no pooler; or
* a measured stage shows a smaller pool (for example 10) keeps p99 within
  the current budget, so a lower default or tunable is justified.

## CRC lab evidence (2026-12-01)

Cluster: OpenShift Local 4.22.14, namespaces `cost-operator` (operator) and
`cost-byoi` (workloads), shared BYOI Postgres in `cost-byoi-infra`
(`postgres:16`, one instance serving `costonprem_koku`, `costonprem_rbac`,
`costonprem_ros`, `costonprem_kruize`). CR `cost-management`, profile `small`,
`spec.rbac.backend: go`. Setup record and raw outputs are attached to the
Jira/PR; the numbers below are copied from them.

**Setup, verbatim**

```
$ oc -n cost-byoi get deployment cost-management-rbac-api -o jsonpath='{.spec.replicas}'
3
$ oc -n cost-byoi get pods -l app.kubernetes.io/component=rbac-api
cost-management-rbac-api-7c7bff78b4-4wzp2   1/1  Running  10.217.0.94
cost-management-rbac-api-7c7bff78b4-ltgrb   1/1  Running  10.217.0.109
cost-management-rbac-api-7c7bff78b4-xkm8r   1/1  Running  10.217.0.108
$ psql -U postgres -c 'SHOW max_connections;'
 max_connections
-----------------
 100
```

Only `rbac-api` exists (no `rbac-worker`) for `backend: go`. The pod label is
`app.kubernetes.io/component=rbac-api`, not `name=rbac-api`.

**Load.** `scripts/loadtest/loadtest.py` ran inside the `koku-api` pod
against the `cost-management-rbac-api` Service
(`GET /api/rbac/v1/access/?application=cost-management&limit=100`, org
`public`, user `alice`, 150 concurrent keep-alive threads). Run 1: 400000
requests, 5200 req/s, 0 errors, p50 18.8 ms, p99 110.9 ms. Run 2: 150000
requests, 4990 req/s, 0 errors. This stresses the same endpoint koku calls but
bypasses koku's own 30 s permission cache and the Envoy gateway; it is a
steady hot-path load, not a replay of koku traffic.

**`pg_stat_activity` under load**

| State | `costonprem_rbac` sessions | Per replica (`client_addr`) |
|---|---:|---|
| At rest (before load) | 3 | 1 idle each |
| Load, sample 1 (12:30:41) | 69 (3 active, 66 idle) | 25 / 19 / 25 (pool still filling) |
| Load, sample 4 (12:31:00) | **75** (all idle at that instant) | **25 / 25 / 25** |

```
 client_backends | rbac | koku | max_connections | superuser_reserved
-----------------+------+------+-----------------+--------------------
              83 |   75 |    7 | 100             | 3
```

Reading it:

* **`replicas × 25` as a ceiling validated**: 3 × 25 = 75 `costonprem_rbac` sessions was the observed peak — a healthy run may use fewer, `replicas × 25` is the capacity to budget.
* **Instance-wide**: 83 client backends of `100 − 3 reserved = 97` usable (75 Mini + 7 koku + 1 other backend such as `rdsadmin`/`autovacuum`; see `02-instance-wide-totals.txt`). A fourth replica could add up to 25 more Mini sessions to reach 100 total, and the shared instance may still not have capacity for all of them.
* **Pool is mostly idle**: 0–3 of the 75 sessions were active at any sample,
  consistent with the C100 result in the concurrency sweep.
* **No failure**: no `FATAL`/`too many connections` in any of the three
  `rbac-api` logs, and a direct `/access/` request after the load returned 200.

**Not measured:** 4 or more replicas (the table rows for 4 and ≥5 are
arithmetic, not a lab run), and decay of idle sessions after load (the
constants set a 5 minute idle time and a 30 minute lifetime).
