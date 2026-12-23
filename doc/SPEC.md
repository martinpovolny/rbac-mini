# rbac-go — Minimal RBAC v1 Replacement Spec

Go replacement for `insights-rbac`, scoped to what `../koku` and
`../koku-service-operator` need on-prem. No full rewrite.

rbac-mini exists only to serve the on-prem install that koku-service-operator
manages. This spec is rbac-mini's own contract: API, CLI behaviour, data model
and authorization. How the operator deploys and configures it (Jobs, CronJob,
CR fields, the Envoy identity header, Keycloak realm requirements, flow
diagrams) is in the operator's
[identity and RBAC design page](https://github.com/project-koku/koku-service-operator/blob/main/docs/design/identity-and-rbac.md). Commands and flags:
[OPERATOR-SWAP.md §0](OPERATOR-SWAP.md#0-current-model-cost-8610-embed).

## 1. Scope

### In scope (must-have)

* `GET /api/rbac/v1/access/?application=&limit=&offset=&order_by=` — the only
  endpoint koku calls at runtime ([koku/koku/rbac.py:189-262](https://github.com/project-koku/koku/blob/main/koku/koku/rbac.py#L189-L262),
  [rbac/management/access/view.py:192-221](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/access/view.py#L192-L221)).
* `GET /api/rbac/v1/status/`, `GET /api/rbac/v1/ready/` — probes
  ([rbac/api/urls.py:27-31](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/api/urls.py#L27-L31), [operator rbac.go `RBACAPIDeployment`](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/rbac.go)).
* `GET /metrics` — Prometheus, ServiceMonitor compat.
* Seed job — `rbac-mini migrate` then `rbac-mini seed` load the schema and
  the `cost-management` / `sources` / `rbac` roles and permissions, which are
  Go data in [internal/seed/seed.go](../internal/seed/seed.go) (replaces
  `python manage.py migrate + seeds --skip-notifications`; the operator runs
  both in its `<cr>-rbac-migrate` Job,
  [migration.go `RBACMigrationJob`](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/migration.go)).
* Bootstrap and sync jobs — `rbac-mini bootstrap` creates the tenant, the
  reporting group and service-account principals for each reporting client
  (operator `<cr>-rbac-bootstrap` Job, `RBACBootstrapJob` in the same file);
  `rbac-mini sync` copies Keycloak users into `principals` (operator
  CronJob, [rbac_keycloak_sync.go](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/rbac_keycloak_sync.go)).
  Direct SQL, no Django ORM.
* Identity header auth — decode `x-rh-identity` (base64 JSON), resolve tenant,
  derive `User{username, admin, org_id, client_id, is_service_account}`
  ([`rbac/rbac/middleware.py`](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/rbac/middleware.py), [`api/models.py:110-152`](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/api/models.py#L110-L152)).
* On-prem UI (v1 User Access, [koku-ui/apps/rbac-ui-onprem](https://github.com/project-koku/koku-ui/tree/main/apps/rbac-ui-onprem) federated wrapper;
  see doc/FINDINGS.md §7). The operator runs with
  `BYPASS_BOP_VERIFICATION=True`, and rbac-go replaces the upstream
  `foo`/`bar`/`baz` stubs ([management/principal/proxy.py:173](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/principal/proxy.py#L173))
  with the profile the Keycloak sync persisted (`email`, `first_name`,
  `last_name`, `is_active`, `is_org_admin`, `user_id`, `type`; email falls
  back to `<username>@local`). The same contract is returned for group
  members.
  * `GET /api/rbac/v1/principals/?limit=&offset=&usernames=&email=&match_criteria=&status=&admin_only=&username_only=&sort_order=&type=`
    — Users page (paginated, `meta{count,limit,offset}`). Defaults mirror
    Django: `status=enabled`, `match_criteria=exact`, `sort_order=asc`,
    `type=user`; `admin_only` applies only to unfiltered requests. An exact
    `usernames=` lookup of an unknown user returns a BYPASS-shaped stub, so
    the user-detail page can tell "filtered out" from "does not exist".
  * `GET /api/rbac/v1/roles/` + `POST|GET|PUT|PATCH|DELETE /api/rbac/v1/roles/{uuid}/`
    (+ `GET .../access/`) — Roles pages + creation wizard. Create validates
    `application ∈ ROLE_CREATE_ALLOW_LIST`
    ([management/role/view.py:validate_role](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/role/view.py)); `resourceDefinitions: []`
    means global scope and is valid. The list honours `name`/`display_name`
    with `name_match`, `system`, `order_by=[-](name|display_name|modified|policyCount)`,
    and `add_fields` (comma-separated `groups_in`, `groups_in_count`, `access`;
    any other value → `400`, upstream `validate_and_get_additional_field_key`).
    The Roles page sends `add_fields=groups_in_count,groups_in,access` and
    renders its Groups and Permissions columns from `groups_in_count` and
    `accessCount` (COST-8762). `username=<user>` (the user-detail page,
    rbac-ui `users/User.tsx`, with `add_fields=groups_in`) lists that user's
    effective roles, as upstream `get_role_queryset`: the roles of the groups
    the user belongs to, the platform-default group, and the admin-default
    group when the stored principal is an org admin (or is the caller and
    the identity header says so). `groups_in` is computed for that user. An
    unknown or inactive user → empty list. `scope=principal` without
    `username` means the caller; `scope` is `org_id` (default) or
    `principal`, any other value → `400`. `username` needs `rbac:role:read`
    even with `system=true` (§6.1). The UI's parameters per endpoint are
    pinned in `internal/server/ui_params_contract_test.go`.
  * `GET /api/rbac/v1/groups/` + membership/role sub-paths used by the UI
    (list, detail, principals, roles) — Groups pages. The list honours
    `name` (with `name_match`), `platform_default`, `admin_default`,
    `system`, and `order_by=[-](name|modified|principalCount|policyCount)`.
    Group members reuse the principal contract and filters.
    `GET .../groups/{uuid}/roles/` lists the roles the group holds, or with
    `exclude=true` (case-insensitive) the org and public roles it does not
    hold, as upstream `obtain_roles_with_exclusion`. The RBAC UI enables
    **Add role** from `exclude=true&limit=1` `meta.count` and fills the Add
    role dialog from `exclude=true` (COST-8763), so `meta.count` always counts
    every match, independent of `limit`/`offset`. Both modes honour
    `role_name`, `role_display_name`, `role_description` (case-insensitive
    contains; `%` and `_` match themselves, as do the role list's `name` and
    `display_name` partial matches), `role_system` (`true|false`) and
    `order_by=[-](name|display_name|modified|policyCount)` (default `name`;
    ties break on `uuid`). An invalid `exclude`, `role_system` or `order_by`
    (including a bare `-`) → `400` with upstream's message. `role_external_tenant` is not supported
    (Mini has no external tenants). The `exclude=true` candidates name roles
    outside the group, so a caller who is not an org admin and has no
    `rbac:role:read` gets an empty list (upstream builds it from the caller's
    visible roles, `get_role_queryset`); the held-roles listing needs only
    `rbac:group:read`.
  * `GET /api/rbac/v1/permissions/?allowed_only=&exclude_globals=` +
    `GET /api/rbac/v1/permissions/options/?field=application&allowed_only=` —
    wizard Step 2 (`allowed_only` filters to `ROLE_CREATE_ALLOW_LIST`).

### Out of scope

* All of v2: `workspaces/, role-bindings/, roles/, principals/` + Kessel/SpiceDB.
* Rest of v1: `auditlogs/`, `cross-account-requests/`, `tenant/opt-in/`,
  service-accounts/IT-service paths — not used by koku or the on-prem UI.
* `MCP mcp/`, `_private/*` (~30 utils), `migration_tool`, Kafka/Debezium
  outbox, Celery worker/beat, BOP/IT/UMB/notifications.
* Valkey/Redis cache. Phase 1 = direct SQL on every request (no cache
  process). `ACCESS_CACHE_ENABLED` / `REDIS_*` envs are ignored (the operator
  no longer sets them); `cache.clear()` / `FLUSHALL` have no equivalent. Koku-side 30 s grant
  cache (`RBAC_CACHE_TTL` in [koku/rbac.py](https://github.com/project-koku/koku/blob/main/koku/koku/rbac.py),
  not set by the operator; `RBAC_CACHE_TIMEOUT=300` is only the cache alias default) absorbs the load. Add `go-redis` only
  if load tests demand it, using existing key format
  `rbac::policy::tenant={org}::user={uuid}` ([management/cache.py:200-260](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/cache.py#L200-L260)).
  **Resolution (2026-11-19):** No rbac-side cache for now — pool fixed the Go
  tail; Mini without cache beats Django+Valkey on median/throughput
  ([LOADTEST.md](LOADTEST.md)). Keep the conditional wording; no Jira.

## 2. API Contract

### GET /api/rbac/v1/access/

Request: `application=cost-management[,sources]`, `limit` (default 10 in DRF,
koku sends `limit=100`), `offset`, `order_by=[-](application|resource_type|verb)`.
Header `X-Rh-Identity: <base64>` required. No DRF permission gate
([`view.py:161`](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/access/view.py#L161)).

Response (must be byte-compatible — koku follows `links.next` as
`base_url + next_link`, [koku/rbac.py:198-238](https://github.com/project-koku/koku/blob/main/koku/koku/rbac.py#L198-L238)). Canonical contract is
[openapi.v1-subset.json](openapi.v1-subset.json), started from
[docs/source/specs/openapi.json](https://github.com/RedHatInsights/insights-rbac/blob/master/docs/source/specs/openapi.json); it covers every
`/api/rbac/v1/` route except `ready/` and `metrics/`:

```json
{
  "meta": {"count": 1},
  "links": {"first": "...", "next": "...", "previous": "...", "last": "..."},
  "data": [
    {"permission": "cost-management:aws.account:read",
     "resourceDefinitions": [{"attributeFilter": {"key": "...", "operation": "equal|in", "value": "..."}}]}
  ]
}
```

Query semantics ([management/querysets.py:244-270](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/querysets.py#L244-L270), [access/view.py:163-190](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/access/view.py#L163-L190)):

1. Resolve `Principal` by username + tenant (lowercased, [principal/model.py:55-58](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/principal/model.py#L55-L58)).
   Unknown principal → empty `data`, HTTP 200 (koku treats `[]` as denied).
   The principal's stored `type` must match the identity: a `User` identity
   resolves only `type=user` principals and a `ServiceAccount` identity only
   `type=service-account` principals, so neither can take the other's grants
   by sharing a username. The org-admin `username` override names the
   principal explicitly and resolves either type. The RBAC-on-RBAC check
   (§6.1) resolves the caller the same way.
2. Join principal → `group_principals` → groups (tenant-scoped + `public`
   tenant platform roles) → policies → policy_roles → roles → access →
   permission + resourceDefinitions.
3. Filter `permission.application IN (requested apps)`. Include
   `platform_default` and `admin_default` (org-admin only) groups
   ([querysets.py:291-316](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/querysets.py#L291-L316)).
4. Deduplicate on `(permission_id, attribute_filter)` with portable
   `SELECT DISTINCT` / `GROUP BY` (never Postgres `DISTINCT ON` —
   [access/view.py:163-166](https://github.com/RedHatInsights/insights-rbac/blob/master/rbac/management/access/view.py#L163-L166) is PG-only). Order/paginate in Go. `status` param:
   only `enabled` supported.

Errors: `400` on bad `order_by`/`status`/v2-org misuse; never `403` from this
endpoint (koku maps non-200 `[]` → deny, `5xx`/conn-error → `424`). An
unreachable or timed-out store answers `503` (see
[Status codes](#status-codes)); the unknown-principal case above stays
`200 []` and must never become `404`.

### Status codes

Failure codes are conventional so callers and the load harness
([LOADTEST.md](LOADTEST.md#measurement-method)) can tell a caller mistake from a
retryable store problem from a bug. Body is always the v1 envelope
`{"errors":[{"detail","status"}]}`.

| Code | When |
|---|---|
| `400` | Invalid query/body, bad enum, duplicate role or group name, unknown permission, protected (system / `platform_default` / `admin_default`) group or role |
| `401` | Missing or invalid `x-rh-identity` |
| `403` | Authenticated caller lacks the `rbac:<resource>:<verb>` grant the request needs (§6.1). Body detail `You do not have permission to perform this action.` Never returned by `/access/`, `/status/`, `/ready/` |
| `404` | Unknown group, role, or (on group membership writes) principal — **tenant-scoped**: another tenant's UUID/username is indistinguishable from a missing one |
| `500` | Unexpected internal error (a store query ran and failed): `"unexpected error"` |
| `503` | Store unreachable or timed out (closed pool, dropped connection, network error, deadline): `"database unreachable"`. Retryable. Same code `ready/` uses |

Intentional contract changes (COST-8624), aligned with upstream insights-rbac
except where noted:

* `POST`/`DELETE /groups/{uuid}/roles/` with an unknown role UUID → `404`
  (was `400`; upstream raises `Http404`, `management/group/definer.py`).
* `POST /groups/{uuid}/principals/` with an unknown username → `404`
  (was `400`; upstream returns `404`, `management/group/view.py`).
  Lookups are scoped to the tenant and requested principal type (§3).
* `POST /groups/{uuid}/principals/` takes upstream's
  `{"principals":[{"username":"..."}]}` body, which rbac-ui sends for users,
  as well as the earlier `{"usernames":[...]}`. Mini adds service accounts by
  username with `principal_type=service-account`, so a principal given by
  `clientId` (upstream's service-account form) → `400` naming that form. A
  body that names no principal → `400` (was `200` with nothing added).
* Store-unreachable / timeout → `503` on every API handler instead of `500`.
  This is a deliberate improvement over Django, which has no such split.
  `GET /access/` therefore answers `503` (koku: `5xx` → `424`), never a
  misleading `200 []`.
* Unchanged `400`: duplicate role name, unknown permission, protected group.

### Role and group shapes

`created` and `modified` are fixed-width UTC timestamps
(`2006-01-02T15:04:05.000000000Z`), so TEXT ordering is chronological on both
databases. Existing rows are backfilled by `migrate`; create/update/patch stamp
them. The UI renders "Last modified" from `modified` on roles, groups, group
roles and user-detail role rows.

* Role list item: `uuid, name, display_name, description?, system, created,
  modified, policyCount, accessCount`, ordered by `order_by` with ties broken
  on `uuid` so pages do not skip or repeat roles (counts always present, also when 0;
  `policyCount`, also for `order_by=policyCount`, counts only policies of the
  requesting org and the public tenant, so other orgs' assignments of a
  shared public role do not leak).
  `add_fields` adds `groups_in: [{name, uuid, description|null}]` (the org's
  groups holding the role, the public platform-default group, and for org
  admins the public admin-default group, as upstream `obtain_groups_in`),
  `groups_in_count` (its length) and `access`. Upstream's always-present
  `applications`, `platform_default`, `admin_default`, `external_role_id` and
  `external_tenant` are not returned. Role detail adds
  `access: [{permission, resourceDefinitions}]`, always present: a role
  without grants returns `"access": []`, never an omitted field or `null`
  (COST-8767; rbac-ui's Add permissions wizard maps over it). The same holds
  for `access` in the list with `add_fields=access`.
* Group list/detail: `uuid, name, description?, principalCount, roleCount,
  platform_default, admin_default, system, created, modified`.
* Group members and `?username_only=true` return the principal contract from
  §4, with the same `status`/`admin_only` filters as `/principals/`.

### GET /api/rbac/v1/status/, /ready/, /metrics

* `status/` → `{"api_version": 1}`, without touching the database. The
  operator uses it for both the liveness and the readiness probe
  ([rbac.go `RBACAPIDeployment`](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/rbac.go)).
* `ready/` → `200 {"ready": true}` when the SQL DB is reachable (`sql.Ping`),
  else `503`. Must work identically for SQLite file and Postgres. The
  operator does not probe it.
* `metrics/` → Prometheus exposition of one request counter, labelled
  `endpoint`, `method`, `code` (a dedicated registry, so no Go or process
  collectors). Keep the label names stable.

## 3. Data Model (11 tables) — SQLite + Postgres portable

Fresh schema, no Django tables. One migration chain applied to both engines
(`golang-migrate` or `goose` with per-dialect files kept identical in effect).
SQLite is the default for dev/test (`DATABASE_URL=sqlite://file.db` or
in-memory); Postgres is prod (operator). CI runs the same suite against both.

Portable type rules (no PG-only DDL):

* PKs: `INTEGER PRIMARY KEY` (autoincrement on both; no `BIGSERIAL`, no
  `SERIAL`, no `GENERATED ...`).
* UUIDs: `TEXT` (36-char string, generated in Go via `google/uuid`; no
  `UUID`/`pgcrypto` type).
* Booleans: `INTEGER 0/1` with Go `bool` mapping (no `BOOL DEFAULT TRUE`
  assumptions; always write explicit `0/1`).
* Timestamps: `TEXT` ISO-8601 UTC (`created`, `modified`); never `timestamptz`,
  `now()`, or PG date functions.
* JSON: `TEXT` column holding a JSON document (`attribute_filter`); marshal /
  unmarshal in Go. No `JSONB`, no JSON operators (`->`, `->>`, `@>`,
  `has_key`), no `GIN` indexes. Filtering on `attributeFilter` content happens
  in Go after `SELECT`, exactly as the Django serializer does.
* Strings: `TEXT` / `VARCHAR(n)` only; `LIKE` with explicit `LOWER(col)`
  instead of `ILIKE`/`icontains`.
* Constraints: plain `UNIQUE`, `FOREIGN KEY ... ON DELETE CASCADE`,
  single-column indexes only. No `ArrayField`, `GIN`/`Trigram`, `CONCURRENTLY`,
  partial/expression indexes.

| Table | Columns (portable types) |
|---|---|
| `tenants` | `id INTEGER PK, org_id TEXT UNIQUE, tenant_name TEXT, account_id TEXT, ready INTEGER` |
| `principals` | `id INTEGER PK, uuid TEXT UNIQUE, username TEXT (lowercase), type TEXT, service_account_id TEXT, user_id TEXT, email TEXT, first_name TEXT, last_name TEXT, is_org_admin INTEGER, is_active INTEGER, cross_account INTEGER, tenant_id INTEGER FK` + unique `(username, tenant_id)` |
| `groups` | `id INTEGER PK, uuid TEXT UNIQUE, name TEXT, description TEXT, platform_default INTEGER, system INTEGER, admin_default INTEGER, created TEXT, modified TEXT, tenant_id INTEGER FK` + unique `(name, tenant_id)` |
| `group_principals` | `group_id INTEGER FK, principal_id INTEGER FK`, PK `(group_id, principal_id)` |
| `policies` | `id INTEGER PK, uuid TEXT UNIQUE, name TEXT, group_id INTEGER FK NULL, system INTEGER, tenant_id INTEGER FK` + unique `(name, tenant_id)` |
| `policy_roles` | `policy_id INTEGER FK, role_id INTEGER FK`, PK `(policy_id, role_id)` |
| `roles` | `id INTEGER PK, uuid TEXT UNIQUE, name TEXT, display_name TEXT, description TEXT, system INTEGER, platform_default INTEGER, admin_default INTEGER, created TEXT, modified TEXT, tenant_id INTEGER FK` + unique `(name, tenant_id)` |
| `permissions` | `id INTEGER PK, application TEXT, resource_type TEXT, verb TEXT, permission TEXT UNIQUE, tenant_id INTEGER FK` |
| `access` | `id INTEGER PK, role_id INTEGER FK, permission_id INTEGER FK, tenant_id INTEGER FK` |
| `resource_definitions` | `id INTEGER PK, access_id INTEGER FK, attribute_filter TEXT (JSON), tenant_id INTEGER FK` |
| `schema_version` | `id INTEGER PK, version INTEGER` — single row stamped by `store.Migrate` with `store.SchemaVersion`; an older binary refuses to run against a newer stamp (forward-only, [OPERATOR-SWAP §7](OPERATOR-SWAP.md#7-upgrade--rollback-note)). Not tenant data. |

Indexes: all `tenant_id` FKs, `permissions(application)`, `principals(username, tenant_id)`, and the access join columns `group_principals(principal_id)`, `policies(group_id)`, `access(role_id)` (schema v2, COST-8626 — without them every request sequential-scans whole tables on multi-tenant databases).

Banned in all queries/migrations (PG-only, all present in the Django codebase):
`DISTINCT ON`, `RETURNING` (except where abstracted), `SELECT ... FOR UPDATE`,
`pgtransaction`/serializable retries, `RawSQL` recursive CTEs, `ArrayField`,
`GIN`/`Trigram`, `ILIKE`, JSON operators, `psycopg2`-specific error handling.
Concurrency: single-writer seed/sync jobs + idempotent `INSERT ... ON CONFLICT
DO NOTHING` where supported by both dialects (else `SELECT`-then-`INSERT` in a
transaction); the read path takes no locks.

Placeholder policy: write queries once with `?` placeholders and rebind to
`$n` for Postgres (e.g. `sqlx.Rebind`), so the same query text runs on both.

Seed data ([internal/seed/seed.go](../internal/seed/seed.go)): `public` tenant +
`Cost Administrator` (`cost-management:*:*`), `Sources administrator`
(`sources:*:*`) and `RBAC Administrator` (`rbac:*:*`, upstream's User Access
administrator), all `admin_default`, plus the public `Default admin access`
group that links them (Django's `seed_group()` parity, so an org admin gets
access without explicit membership). It also seeds the system roles an org
admin binds to groups: `Cost Price List Administrator`, `Cost Price List
Viewer`, `Cost OpenShift Viewer` and `RBAC Principal Viewer` (§6.1); none is
`admin_default` or `platform_default`. Finally, the granular permission catalog
the role wizard lists. The permission strings came from the operator's former
Django seed JSON.
The seed job must be idempotent (`get_or_create` semantics) and must upgrade
rows seeded before a flag existed (the code issues an `UPDATE` after
`INSERT ... ON CONFLICT DO NOTHING`).

`rbac-mini bootstrap --org … --users …` materializes CMMO / service-account
principals for an org: tenant + `Cost Management reporting service accounts` group with **Sources
administrator** (`sources:*:*`) ensured and any leftover **Cost Administrator**
bind removed. Principals are stored as `type=service-account` so Keycloak sync
prune (which deletes orphan `type=user` rows) cannot remove service accounts
such as `service-account-cost-management-operator` that never appear in Keycloak's usable user list.
Only a `ServiceAccount` identity resolves these principals (see `/access/`)
([COST-8231](https://redhat.atlassian.net/browse/COST-8231)). Rerunning bootstrap
finds its group through the tenant-unique `CI Test Admin Policy` and migrates
that group in place (name and `system=1`), preserving its ID, memberships, and
additional role assignments. This covers the legacy `CI Test Admin` group,
including one an earlier bootstrap adopted with `system=0`, and a bootstrap group
an administrator renamed. A different group that already uses the reporting name
stops bootstrap with an error asking to rename or delete it. A Keycloak sync whose
`SYNC_GROUP` still names `CI Test Admin` resolves to the renamed group while no
group with the legacy name exists.

On-prem User Access lists these accounts with `GET /principals/?type=service-account`
or `type=all`. For additional roles, an org admin adds the service account to
an ordinary group that carries those roles. Use
`POST /groups/{uuid}/principals/?principal_type=service-account` with
`{"usernames":["service-account-cost-management-operator"]}`. To remove members, `DELETE` takes
upstream's comma-separated `usernames=` and `service-accounts=` query
parameters and answers 204; both kinds change in one transaction. Without
those parameters it reads the same body as `POST`, of one `principal_type`.
The group member list supports the same principal type and an optional
`principal_username` filter: a case-insensitive substring of the username,
for users and service accounts. Selecting the service account
in Users opens Groups with `GET /groups/?service_account=service-account-cost-management-operator`.
The exact gateway username filter returns the tenant groups with that
service account as an explicit member.

Membership changes are scoped to the org and principal type. They apply
atomically, require an org admin for service accounts, and do not add service
accounts to platform-default or admin-default groups. Like upstream, the API
does not add principals to or remove them from `system` groups, which includes
the bootstrap reporting group; bootstrap and Keycloak sync maintain that
membership. The API also refuses to rename, delete, or change the roles of a
`system` group (`400 "<ACTION> cannot be performed on system groups."`, with
ACTION `UPDATE`, `DELETE`, `ADD ROLES` or `REMOVE ROLES`). Upstream clones a
system platform-default group on a role change instead; rbac-mini's only
non-default system group is the reporting group, whose roles apply to every
reporting client. Bootstrap continues to
supply the base Sources grant. Create a separate group for additional roles
so changing or removing that membership leaves the Sources grant intact.

## 4. Identity Header

`x-rh-identity` = base64 JSON: `{org_id, identity:{type: User|ServiceAccount,
user:{username, is_org_admin}, service_account:{client_id, username}}, entitlements}`.
Lowercase usernames. Service accounts never org-admin, and they resolve only
`type=service-account` principals (`service_account.username`, else
`service-account-<client_id>`). Missing/invalid header
→ `401`; valid header, unknown tenant → auto-create tenant row (`ready=true`),
empty access (matches bootstrap behavior).

## 5. Operator Integration

* Env accepted: `API_PATH_PREFIX` (ignored: routes are always under
  `/api/rbac/v1/`), `DATABASE_URL` (preferred:
  `sqlite:///path.db` for dev/test, `postgres://...` for prod) or legacy
  `DATABASE_{HOST,PORT,NAME,USER,PASSWORD}` (Postgres; user/password are
  URL-encoded when assembling the DSN), `PGSSLMODE` (maps to `sslmode` on
  the assembled URL; default `disable`; the operator sets this from
  `spec.database.sslMode`),
  `REDIS_HOST/PORT/*` (ignored), `DJANGO_SECRET_KEY` (ignored),
  `ACCESS_CACHE_ENABLED` (ignored, treat as false), `ROLE_CREATE_ALLOW_LIST`.
* Listens `:8080`, plain HTTP (`RBACAPIDeployment`, `RBACAPIService`,
  `RBAC_SERVICE_{HOST,PORT,PATH=/api/rbac/v1/access/,PROTOCOL=http}`).
* Migration+seed as `initContainer` or `Job` equivalent to
  [migration.go `RBACMigrationJob`](https://github.com/project-koku/koku-service-operator/blob/main/internal/resources/migration.go) (idempotent SQL, no `manage.py`).
* Keycloak sync (`rbac-mini sync`, a CronJob): authenticates with
  client-credentials and finds the users per org. With `SYNC_ORG_ID` set it
  lists all realm users for that one org. Without it, which is how the
  operator runs it, it discovers orgs from Keycloak groups whose name starts
  with `SYNC_ORG_GROUP_PREFIX` (default `org-`), takes `org_id` and
  `account_number` from the group's attributes, and syncs that group's
  members. A matching group without an `org_id` attribute is skipped without
  a log line. It upserts `principals` with their profile (`email`, names,
  `enabled`) and the realm role named by `SYNC_ORG_ADMIN_SUBGROUP` (default
  `org-admin`; in rbac-go the value is the realm role, not the nested group
  the Django script logs), adds them to `SYNC_GROUP` when set (empty by
  default: principals only, access comes from the platform/admin default
  groups), and `SYNC_PRUNE_ORPHANS` (default `true`) deletes that tenant's `type=user`
  rows that are no longer members. Pruning only runs for an org whose pass saw
  at least one usable member (a username not starting with `service-account-`):
  removing the last user from an `org-` group leaves the existing principals in
  place, and a group that lost the prefix or its `org_id` attribute is not
  visited at all. Don't rely on the sync to remove those users. Two `org-`
  groups with the same `org_id` share one tenant, so the second pass prunes the
  first group's users. A 403 on the role lookup keeps the user sync and leaves
  `is_org_admin` false. The Keycloak client needs the `realm-management`
  roles `view-users`, `query-users` and `view-realm`, and the `roles` and
  `kc-admin-api` client scopes; without the scopes Keycloak answers 401. TLS
  uses the system trust store: `KEYCLOAK_TLS_VERIFY`, which the operator
  sets, is not read. Disabled users are
  kept: they still exist, keep group bindings, and can be re-enabled; the API
  hides them with the default `status=enabled` filter. This replaces the
  separate `principal-profile` sidecar — Keycloak is read only by the sync.
* No Celery, no Kafka, no Clowder dependency.

## 6. Non-Goals / Non-Requirements

No Valkey client, no JWT/BOP/IT-service calls, no cross-account flows, no
resource-scoped RBAC grants. Authorization is the RBAC-on-RBAC subset in §6.1.

### 6.1 Authorization (RBAC-on-RBAC subset)

The gateway authenticates (JWT → `x-rh-identity`) but does not authorize, so
rbac-mini gates its own API (`authorize` in `internal/server/authz.go`),
mirroring upstream's `*AccessPermission` classes:

| Request | Allowed when |
|---|---|
| any request, org admin | always |
| `GET /access/`, `/status/`, `/ready/`, `/metrics/` | any authenticated caller (koku reads `/access/` as the end user) |
| `GET /roles/?system=true` (the list only; detail and `…/access/` ignore the parameter, so it opens nothing there) | any authenticated caller (upstream parity), unless `username=` or `add_fields=groups_in`/`groups_in_count` is given: a user's roles and the org's group names need `rbac:role:read` (with it, `groups_in` is returned as upstream does) |
| `GET` roles / groups (incl. `…/principals/`, `…/roles/`) / principals / permissions | `rbac:role:read` / `rbac:group:read` / `rbac:principal:read` / `rbac:permission:read` |
| `GET /groups/{uuid}/roles/?exclude=true` (roles the group does not hold) | `rbac:group:read` to reach the route; without `rbac:role:read` the list is empty |
| `POST/PUT/PATCH/DELETE` roles / groups | `rbac:role:write` / `rbac:group:write` |
| `POST/DELETE /groups/{uuid}/principals/` | `rbac:group:write` **and** `rbac:principal:write` (membership is the escalation path) |
| any other mutating request | org admin only |

`*` is accepted for resource and verb (`rbac:*:*`, `rbac:group:*`,
`rbac:*:read`). Read does not imply write and write does not imply read.
Grants come from the caller's own access list (same query as `/access/`,
inactive principals get none). Only unconditional grants count: a grant that
carries `resourceDefinitions` is ignored, because rbac-mini cannot scope RBAC
resources and a scoped grant must fail closed instead of widening to unscoped.
The same permission also held unscoped through another role still counts.
An unreadable access list answers 5xx, never allowed. Missing or invalid
identity still answers 401.

Delegation: custom roles cannot carry `rbac:*` permissions
(`ROLE_CREATE_ALLOW_LIST`), so seed ships two system roles an org admin binds
to a group: **RBAC Administrator** (`rbac:*:*`) and **RBAC Principal Viewer**
(`rbac:principal:read`). RBAC Administrator is also `admin_default`, as
upstream's User Access administrator is: org admins pass every check above
anyway, and listing `rbac:*:*` in their `/access/` is what the RBAC UI's route
guards check. RBAC Principal Viewer is neither `admin_default` nor
`platform_default`, so by default only org admins can read or change RBAC data
(ordinary users still get their own `/access/`). Upstream's platform-default
`rbac:principal:read` is deliberately not seeded.

Operator tests: the gateway suite
([`suites/auth/test_rbac_gateway.py`](https://github.com/project-koku/koku-service-operator/blob/main/test/pytest/suites/auth/test_rbac_gateway.py))
checks that a user with no `rbac` grant gets 403 on `GET /groups/`. A test
identity that reads the principal list needs `rbac:principal:read` (bind
**RBAC Principal Viewer**): `rbac:group:read` alone opens group reads only.

## 7. Acceptance

1. `go test ./...` runs with **no Docker** against SQLite (in-memory/file) and
   covers: access query (admin, grouped user, unknown user,
   service account, `in`/`equal` filters, pagination links shape), identity
   parsing, seed idempotency.
2. Same suite passes against real Postgres in CI (`make test-sqlite`,
   `make test-postgres`); no query text differs except placeholder rebinding.
3. Koku [koku/test_rbac.py](https://github.com/project-koku/koku/blob/main/koku/koku/test_rbac.py) logic passes against it (follow `links.next`,
   `424` only on `5xx`/down).
4. On a cluster, the operator's `e2e-pytest` and `e2e-iqe` jobs pass with
   rbac-mini as the RBAC service.
5. Query latency (BenchmarkAccessQuery: 200 principals, 5 permissions with
   resourceDefinitions each, Apple M1 Max): SQLite :memory: ~0.7ms/op,
   Postgres 16 over localhost TCP ~3.7ms/op — far inside the 50ms budget
   for the single join query behind koku's 30 s cache. Re-run with
   `go test ./internal/access/ -run NONE -bench AccessQuery`.
6. `go vet` + `sqlfluff`-style review: `grep -riE "DISTINCT ON|FOR UPDATE|RETURNING|ILIKE|::jsonb|GIN|pgcrypto|ArrayField" rbac-go/` is clean.

## 8. Test Reuse (adapted, not copied verbatim)

Django tests require ORM + Postgres + mocks; Go tests are black-box HTTP +
SQLite with the same scenarios/fixtures. Sources (parent repo paths):

* [`tests/management/access/test_view.py`](https://github.com/RedHatInsights/insights-rbac/blob/master/tests/management/access/test_view.py) — fixture graph (`setUp:39-135`:
  tenant → principal → group → policy → role → access/permission +
  `resourceDefinitions`) and helpers (`create_role:147`, `create_policy:161`,
  `create_platform_default_resource:170`, `create_role_and_permission:182`)
  map 1:1 to the §3 tables. Port as table-driven Go tests:
  `test_get_access_success:190` (2 records, `meta.limit`, platform-default
  fallback), `empty_access_with_service_account:228`,
  `with_service_account:243`, `unique_records:340`, `null_value:384`,
  `none_value:461`, `no_app:637`, `multiple_apps:679`,
  `no_partial_match:719`, `no_subset:763`, `no_match:942`, `limit:986`,
  `pagination:1048`, `invalid_ordering/limit:1096-1107`.
  Drop: `@patch is_v2_access_check…`, `TenantCache`/`PRINCIPAL_CACHE`,
  `V2TenantBootstrapService`, `Workspace` bootstrap (`:66-68,83-92`).
* [`tests/identity_request.py`](https://github.com/RedHatInsights/insights-rbac/blob/master/tests/identity_request.py) (`_create_request_context`) — reimplement the
  `x-rh-identity` minting helper in Go (user, org-admin, service-account
  variants) for all fixture setup.
* [koku/koku/test_rbac.py:120](https://github.com/project-koku/koku/blob/main/koku/koku/test_rbac.py#L120) + [koku/rbac.py:67-181](https://github.com/project-koku/koku/blob/main/koku/koku/rbac.py#L67-L181)
  (`_normalize/_process_acls`, `links.next` following, `[]` on non-200) —
  port as [contract_test.go](../internal/contract/contract_test.go) against [openapi.v1-subset.json](openapi.v1-subset.json).
* The operator's former e2e `test_rbac_access.py` (`RBAC_SETUP_SCRIPT`,
  since removed from the operator) — alice/bob/carol personas as Go
  seed-fixture tests.
* Explicitly not ported: [tests/rbac/test_cache.py](https://github.com/RedHatInsights/insights-rbac/blob/master/tests/rbac/test_cache.py) (no Valkey),
  mocked redis/kafka/kessel/BOP tests, v2/Kessel assertions
  (`test_access_v2_*:1297-1398`), cross-account (`:527-573`, out of scope).

Layout: [internal/access/access_test.go](../internal/access/access_test.go) (SQLite fixtures mirroring
[test_view.py:setUp](https://github.com/RedHatInsights/insights-rbac/blob/master/tests/management/access/test_view.py#L39), one subtest per case above) + [contract_test.go](../internal/contract/contract_test.go)
(koku client logic). Both run under `make test-sqlite` and
`make test-postgres`.
