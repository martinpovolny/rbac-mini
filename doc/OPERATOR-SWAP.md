# Operator swap: insights-rbac → rbac-mini (on-prem)

How `koku-service-operator` runs this binary. The **canonical operator-side
docs** live in the operator repo:
[docs/development/rbac-backend-go.md](https://github.com/project-koku/koku-service-operator/blob/main/docs/development/rbac-backend-go.md)
(COST-8610 / COST-8598).

## 0. Current model (COST-8610 embed)

`spec.rbac.backend: go` uses the **`rbac-mini` binary built into the operator
image** at `/usr/local/bin/rbac-mini`. The operator Dockerfile pins a Mini
git SHA (`RBAC_MINI_REF`). **`spec.rbac.image` is ignored** for the go
backend.

| Item | Value |
|---|---|
| Binary in operator image | `/usr/local/bin/rbac-mini` |
| Workload image | Always `OperatorImage` (`--operator-image` / OLM CSV) |
| Commands | `rbac-mini serve`, `migrate`, `seed`, `bootstrap`, `sync` |
| Bump Mini | Merge Mini → bump `RBAC_MINI_REF` in the operator `Dockerfile` → ship a new operator image |

Earlier drafts used a separately published Quay image
(`quay.io/martin_povolny/rbac-go`). That path is **superseded** by the embed;
keep [LIVE-CLUSTER-TEST.md](LIVE-CLUSTER-TEST.md) only as historical CRC
evidence from that era.

## 1. Open decisions (still relevant)

1. **Multi-org Keycloak sync**: RESOLVED — `sync` without `--org` discovers
   orgs from Keycloak groups (`--org-group-prefix`, default `org-`, env
   `SYNC_ORG_GROUP_PREFIX`), reads per-group `org_id`/`account_number`
   attributes, and syncs members per org. `SYNC_GROUP` is optional and empty
   by default; the org-admin source is the realm role named by
   `SYNC_ORG_ADMIN_SUBGROUP` (default `org-admin`). Single-org `--org` mode
   is kept for tests/ops.
   **Resolution (2026-11-19):** Closed for tracking; no Jira.
2. **Seed parity**: rbac-mini seeds `Cost Administrator`, `Sources
   administrator` and `RBAC Administrator` (all `admin_default`), the public `Default admin access`
   group, the granular cost-management/sources permission catalog the role
   wizard lists, and the packaged system roles below (operator-parity
   grants, not `admin_default`, not on Default admin access)
   ([rbac_seed/data/](https://github.com/project-koku/koku-service-operator/tree/main/internal/resources/rbac_seed/data)).

   **Expected Mini roles (after COST-8184):**

   | Role | Flags | Notes |
   |------|-------|-------|
   | Cost Administrator | `admin_default` | already seeded |
   | Sources administrator | `admin_default` | already seeded |
   | Cost Price List Administrator | packaged | [COST-8619](https://redhat.atlassian.net/browse/COST-8619) |
   | Cost Price List Viewer | packaged | [COST-8619](https://redhat.atlassian.net/browse/COST-8619) |
   | Cost OpenShift Viewer | packaged | `cost-management:openshift.cluster:*` — [COST-8184](https://redhat.atlassian.net/browse/COST-8184) |
   | RBAC Administrator | `admin_default` | `rbac:*:*`; upstream's User Access administrator: org admins see it in `/access/` (the RBAC UI's route guards), and it delegates RBAC administration when bound to a group ([SPEC §6.1](SPEC.md)) |
   | RBAC Principal Viewer | packaged | `rbac:principal:read`; lets a group list users. Not in Django's seed |
   | Default admin access (group) | `admin_default` | links the three admin_default roles only |

   **Intentionally omitted:** Cost Cloud Viewer (cloud ingest is largely
   irrelevant on-prem). **Must not appear from Mini seed:** Django platform
   junk (Notifications \*, Approval \*, Inventory \*, OCM \*, User Access \*,
   `* Local Test`). Mini replaces Django; junk goes away by not seeding it.
   **Resolution (2026-11-19 / 2026-11-24):** Price List roles —
   [COST-8619](https://redhat.atlassian.net/browse/COST-8619); OpenShift
   Viewer — [COST-8184](https://redhat.atlassian.net/browse/COST-8184).

## 2. API Deployment ([rbac.go: RBACAPIDeployment](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/rbac.go))

| Current (Django) | rbac-mini (`backend: go`) |
|---|---|
| Image from `spec.rbac.image` | Operator image (`OperatorImage`) |
| `Command: gunicorn`, `Args: rbac.wsgi --bind=0.0.0.0:8080 ...` | `Command: ["/usr/local/bin/rbac-mini", "serve"]`, `Args: ["--addr", ":8080"]` |
| `WorkingDir: /opt/rbac/rbac` | remove (static binary) |
| `rbacEnv()`: `DATABASE_*`, `PGSSLMODE`, `REDIS_*`, … | keep: `DATABASE_*` + `PGSSLMODE` assemble the DSN ([SPEC.md §5](SPEC.md#5-operator-integration)); Redis/Django vars are accepted no-ops |
| Liveness/readiness `GET /api/rbac/v1/status/` | unchanged |
| Port `8080/http`, Service, Envoy `/api/rbac/` route | unchanged |
| `spec.rbac.api.replicas` (default 1) | same field; each Mini replica holds up to 25 Postgres connections — see [§6 connection budget](#postgres-connection-budget-cost-8622) |

## 3. Deletions (go backend)

* `RBACWorkerDeployment` (celery) and the beat scheduler: no async work left.
* `KeycloakSyncConfigMap` (embedded Python sync script): replaced by
  `rbac-mini sync`.
* Seed ConfigMap mounts: permission catalog is compiled into Mini.
* `WaitForValkeyInitContainer` on rbac pods: Mini never dials Valkey.
  (Valkey itself stays — koku core still uses it.)

## 4. Migration/seed Job

```
/usr/local/bin/rbac-mini migrate && /usr/local/bin/rbac-mini seed
```

Same Job + revision bump mechanism as Django. Both commands are idempotent.

## 5. Keycloak sync CronJob

```
/usr/local/bin/rbac-mini sync --keycloak-url $KEYCLOAK_URL --realm $KEYCLOAK_REALM \
  --client-id $KEYCLOAK_CLIENT_ID --client-secret $KEYCLOAK_CLIENT_SECRET \
  --org $ORG_ID [--group $SYNC_GROUP] \
  [--org-admin-role $SYNC_ORG_ADMIN_SUBGROUP] [--prune-orphans=$SYNC_PRUNE_ORPHANS]
```

Env names map 1:1 except org/group resolution (see §1.1).

## 6. Database

Same `costonprem_rbac` database, Mini tables
([SPEC.md §3](SPEC.md#3-data-model-11-tables--sqlite--postgres-portable)).
They coexist with Django tables; drop the old ones in a later release.
`waitForRBACDB` initContainer unchanged. When the operator sets
`PGSSLMODE` from `spec.database.sslMode`, Mini honors it on the assembled
Postgres URL (user/password are URL-encoded).
**Resolution (2026-11-19):** Keep Django tables until after next-year GA so
rollback to insights-rbac stays possible; no Jira for now.

Mini and Django table sets are **disjoint** (Mini: `tenants`, `principals`,
`groups`, `roles`, …; Django: `api_*` / `management_*`), so a backend flip in
either direction never deletes or rewrites the other side's data (see
[§7 "Data on rollback"](#data-on-rollback-backend-flip), COST-8621).

### Postgres connection budget (COST-8622)

Each `rbac-mini serve` process holds **up to 25** Postgres connections
(`MaxOpenConns = MaxIdleConns = 25`,
[store.go](../internal/store/store.go); a fixed constant, not an env var or CR
field). The pool opens lazily and reaches 25 under concurrent `GET /access/`
load. After load stops, up to 25 idle sessions can remain for up to 5 minutes
before the pool closes them.

The operator knob is `spec.rbac.api.replicas` (default **1** in every sizing
profile; `backend: go` has no `rbac-worker`). Ceiling for Mini alone:

```
mini connections  =  spec.rbac.api.replicas × 25
```

| `spec.rbac.api.replicas` | Mini ceiling | vs shared `max_connections=100` |
|---:|---:|---|
| 1 (default) | 25 | Comfortable (~25% of 100) |
| 2 | 50 | OK if koku and other pools leave headroom |
| 3 | 75 | Tight; measured on CRC, see below |
| 4 | 100 | No headroom for koku, ROS, admin or sync |
| ≥5 | ≥125 | Exceeds 100 |

**`max_connections` is instance-wide.** On a BYOI Postgres it is shared by
koku (`costonprem_koku`), ROS, Kruize and Mini (`costonprem_rbac`), not
reserved for Mini. Postgres also holds back `superuser_reserved_connections`
(default 3), so ordinary roles get 97 of 100. Budget the sum:

```
Σ pools of all apps on the instance + Jobs  <  max_connections − superuser_reserved_connections
```

* **Burst sessions:** `rbac-mini migrate`, `seed` and `sync` Jobs each open a
  few short-lived sessions. Leave a small reserve (about 5) for them and for
  `psql`/admin access.
* **Django backend for comparison:** `backend: django` runs
  `gunicorn --workers=2 --threads=2` per API replica (`rbacAPIArgs`), so
  up to 4 persistent connections per replica, plus the Celery `rbac-worker`
  Deployment. The load test exhausted a 100-connection Postgres at high
  concurrency, which is why the harness raises it to 300
  ([LOADTEST.md](LOADTEST.md#findings)). Switching to `backend: go` with the same
  replica count therefore raises the per-replica ceiling (4 → 25) even
  though Mini is lighter on CPU and memory.
* **Do not lower the pool to fit.** At C100 a single Mini replica used 25
  pooled sessions with 1–5 running a query at a time
  ([concurrency sweep](LOADTEST.md#concurrency-sweep-where-the-pool-stops-mattering)).
  If the instance is tight, run fewer replicas or raise `max_connections`
  (and add a pooler such as PgBouncer if needed); one Mini replica already
  sustains the measured access load on the hot path.
* **Lab evidence and tunability recommendation:**
  [notes/COST-8622-pool-tunability.md](notes/COST-8622-pool-tunability.md).
  Decision: the pool **stays fixed** (docs-only guidance).

### RBAC API resource sizing (COST-8625)

`backend: go` runs Mini in its **own** Deployment, not as a sidecar:
`RBACAPIDeployment` ([rbac.go](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/rbac.go))
→ container `rbac-api`. Its resources used to be the Django-sized sizing-profile
entry (`250m`/`500m` CPU, `512Mi` request / `1Gi` limit memory) for every
profile. They are now backend-conditional.

**Footprint basis** ([FOOTPRINT.md](../scripts/loadtest/results/footprint/FOOTPRINT.md),
[LOADTEST.md Footprint](LOADTEST.md#footprint)),
no container limits applied during the run:

| | Idle (before) | Peak under load | CPU per request |
|---|---:|---:|---:|
| `rbac-go` (`rbac-go-srv`) | 7 MiB | **~20 MiB** | 0.51 ms |
| `insights-rbac` (Django, 22 gunicorn processes) | | ~2.1 GiB | |

**Defaults for the `rbac-api` container:**

| `spec.rbac.backend` | Memory request / limit | CPU request / limit |
|---|---|---|
| `go` | **`64Mi` / `128Mi`** | `250m` / `500m` (unchanged) |
| `django` or empty | `512Mi` / `1Gi` (unchanged) | `250m` / `500m` (unchanged) |

* **Band and pick:** the target request band is **50–100 MiB** (2.5–5× the
  ~20 MiB peak). The chosen value is **`64Mi`** (~3× peak, power of two). The
  `128Mi` limit leaves headroom for Go GC and short bursts; do not set the
  limit at or near the request.
* **Same for every profile** (`small`/`medium`/`large`/`xlarge`): Mini's
  footprint does not depend on the koku sizing tier.
* **CPU is not lowered.** `0.51` CPU-ms per request means roughly 0.05 core at
  100 req/s, so `250m` is already generous, but there is no soak evidence to
  lower it safely.
* **Caveat:** the footprint run used a single org. The
  [multi-org stage](LOADTEST.md#stage-multi-org-realism) shows higher query
  cost with many orgs but did not re-run `footprint.sh`; if you run
  thousands of orgs, watch memory and raise the override below.

**Override (BYOI or a larger org count):** explicit
`spec.rbac.api.resources` wins over the defaults for both backends:

```yaml
apiVersion: service.costmanagement.openshift.io/v1alpha1
kind: CostManagementServiceConfig
metadata:
  name: cost-management
spec:
  rbac:
    backend: go
    api:
      resources:
        requests: {cpu: 100m, memory: 100Mi}
        limits:   {cpu: 500m, memory: 256Mi}
```

Setting either `requests` or `limits` replaces the whole default block, so
set both.

## 7. Upgrade / rollback note

Tracked in [COST-8620](https://redhat.atlassian.net/browse/COST-8620).

**Findings**

* With `backend: go`, the Mini binary is embedded in the operator image
  (`/usr/local/bin/rbac-mini`, pinned by `RBAC_MINI_REF` in the operator
  Dockerfile); `spec.rbac.image` is ignored.
* A CMSC `status.upgrade` / CR rollback restores the CR **spec** only. It
  does **not** bring back the previous Mini binary. Getting the previous
  Mini requires rolling the operator Deployment back to the previous operator
  image (image pin / Deployment rollback).
* The database never rolls back with either. Before schema versioning,
  `store.Migrate` was idempotent but unversioned, so an older binary could
  open a newer schema and "work" until it silently misbehaved.

**Recommendation: forward-only.** The DB schema only moves forward; there are
no down-migrations and no expand/contract framework. An older binary that
includes the guard refuses to run against a newer schema instead of guessing;
images released before schema versioning have no such check (see Findings),
so do not roll back to one and expect protection.

**Guard behavior**

* `store.Migrate` stamps a single-row `schema_version` table with the
  binary's `store.SchemaVersion` (currently `2`; bumped with every schema
  change). Stamping is idempotent.
* Before applying any DDL, `Migrate` reads the stamp. If it is **newer** than
  the binary's `SchemaVersion`, it returns an error and changes nothing (the
  stamp is never rewritten by a refused run). The stamp itself is monotonic:
  it never lowers a version, and a run that finds a newer stamp after
  migrating fails rather than reporting success.
* Every entry point (`serve`, `migrate`, `seed`, `bootstrap`, `sync`) goes
  through `prepareDB` → `Migrate`, so after an operator image rollback to an
  image that includes this guard, the migrate Job fails and `serve`
  crash-loops with `database schema version N is newer than this binary (M):
  the operator image was rolled back — …`. That is intended: loud, not
  silent. The refusal applies only when the rollback target contains this
  check; images released before schema versioning run an unversioned
  `Migrate()` and do not refuse.
* A database created before versioning has no stamp row (version 0): it
  migrates forward and is stamped.
* There is deliberately **no bypass flag or env var**.

**Recovery paths** (pick one)

1. **Roll the operator image forward** to a release whose Mini
   `SchemaVersion` is at least the database's. This is the normal fix.
2. **Restore the database** from a backup taken before the upgrade, then run
   the older operator image. Data written since the upgrade is lost.

### Data on rollback (backend flip)

Tracked in [COST-8621](https://redhat.atlassian.net/browse/COST-8621).
Decision (2026-11-27): no coexistence mechanism; rollback is non-destructive
by construction.

* Mini and insights-rbac use separate table sets in the same
  `costonprem_rbac` database ([§6](#6-database)). Neither backend's
  migrate/seed/sync can address the other's tables, so Django's
  `manage.py seeds` cannot prune Mini rows. Mini code has no
  `DROP TABLE` / `TRUNCATE`; its seeds are idempotent upserts.
* Rolling back to `backend: django` makes Django serve **its own** tables,
  frozen at their pre-flip state. Mini-era groups/policies are invisible
  there (not deleted), and `/access/` reflects Django-era defaults.
* Changes made while on Mini stay in Mini's tables and reappear on the next
  flip to `backend: go`. Re-running bootstrap is not needed after a
  rollback; it only matters when Mini tables are fresh (new cluster/DB).
* **Beta limitation:** Django-era custom RBAC config (custom groups, roles,
  assignments) does not carry into Mini. Mini starts from seeded defaults +
  Keycloak-synced principals. Org admins are unaffected (admin defaults are
  seeded on both sides); non-admin users whose access came from custom Django
  groups need that config re-created while on Mini. That includes delegated
  RBAC administration: Mini gates `/api/rbac/v1/` roles, groups, principals
  and permissions on `rbac:<resource>:<verb>` grants ([SPEC §6.1](SPEC.md)),
  and Django's platform-default `rbac:principal:read` is not seeded, so after
  the flip only org admins can use those endpoints until an admin binds
  **RBAC Administrator** / **RBAC Principal Viewer** to a group.

## 8. Verification

1. `make test-postgres` green against a scratch Postgres.
2. Operator e2e personas when a `backend: go` job exists (beta today: unit
   tests + manual CRC smoke — see operator
   [rbac-backend-go.md](https://github.com/project-koku/koku-service-operator/blob/main/docs/development/rbac-backend-go.md)).
3. Gateway/IQE bootstrap uses
   `rbac-mini migrate && rbac-mini seed && rbac-mini bootstrap --org … --users …`.
   Bootstrap ensures **Sources administrator**, strips leftover **Cost
   Administrator**, and creates `type=service-account` principals so Keycloak
   sync prune cannot remove service accounts such as `service-account-cost-management-operator`
   ([COST-8231](https://redhat.atlassian.net/browse/COST-8231)).
