# Live-cluster test runbook (CRC: cost-operator, cost-byoi)

Goal: prove the `backend: go` swap end to end on a real cluster before
touching any defaults. Prerequisites: `crc start`, `oc login -u kubeadmin`,
namespaces `cost-operator` (operator) and `cost-byoi` (workloads) exist.

> **COST-8610 note:** the go backend now ships as **`rbac-mini` embedded in
> the operator image** (`/usr/local/bin/rbac-mini`). `spec.rbac.image` is
> ignored for `backend: go`. Prefer the operator guide
> [rbac-backend-go.md](https://github.com/project-koku/koku-service-operator/blob/main/docs/development/rbac-backend-go.md)
> (`make crc-operator-image`, then patch only `spec.rbac.backend: go`).
> Sections below that build a separate Quay `rbac-go` image are **historical**
> (pre-embed CRC evidence); keep them for the recorded results later in this
> file, but do not use them for new runs.

## 0. Preconditions

```bash
crc status                      # must be Running
oc whoami                       # kubeadmin
oc get namespaces cost-operator cost-byoi
oc -n cost-byoi get costmanagementserviceconfig  # note the CR name
```

## 1. Build + push rbac-mini (historical — separate Quay image)

```bash
cd /path/to/rbac-mini
docker buildx build --platform linux/amd64,linux/arm64 \
  -t quay.io/<user>/rbac-mini:<tag> --push .
docker buildx imagetools inspect quay.io/<user>/rbac-mini:<tag>
# expect: linux/amd64 + linux/arm64 manifests
```

## 2. Build + push the operator from the swap branch

```bash
cd /path/to/koku-service-operator
git log --oneline -1
# Embed path (current): pin is in Dockerfile; optional local Mini:
#   make crc-operator-image RBAC_MINI_LOCAL_DIR=../rbac-mini
make docker-build docker-push IMG=quay.io/<user>/koku-service-operator:rbac-mini-test
```

If CRC cannot pull from quay (private repo / no route), mirror images into
the CRC internal registry instead (or use `make crc-operator-image`).

## 3. Deploy the test operator

```bash
oc -n cost-operator set image deployment/<operator-deploy> \
  manager=quay.io/<user>/koku-service-operator:rbac-mini-test
oc -n cost-operator rollout status deployment/<operator-deploy>
```

## 4. Flip one CR to the Go backend

```bash
CR=<cr-name>   # from step 0
# Current (embed): image is ignored — only backend matters.
oc -n cost-byoi patch costmanagementserviceconfig $CR --type=merge \
  -p '{"spec":{"rbac":{"backend":"go"}}}'
# Historical (separate Quay image) looked like:
# -p '{"spec":{"rbac":{"backend":"go","image":{"repository":"quay.io/martin_povolny/rbac-go","tag":"v0.3.6"}}}}'
```

Watch the rollout (no worker expected):

```bash
oc -n cost-byoi get deployments | grep -i rbac     # api only, no rbac-worker
oc -n cost-byoi rollout status deployment/<cr>-rbac-api
oc -n cost-byoi get jobs | grep rbac-migrate       # migrate && seed ran
oc -n cost-byoi logs job/<cr>-rbac-migrate         # expect "Seeding complete"
```

## 5. Verify serving path

```bash
# Probes (operator already gates on /status/)
oc -n cost-byoi exec deploy/<cr>-rbac-api -- \
  wget -qO- http://localhost:8080/api/rbac/v1/status/
# → {"api_version":1}

# Access path through koku (admin bypass + seeded Cost Administrator):
# create alice/bob/carol groups via e2e RBAC_SETUP_SCRIPT equivalent, then
# run operator e2e: test/pytest/suites/e2e/test_rbac_access.py
```

### Multi-replica connection check (COST-8622)

With `spec.rbac.api.replicas: 3`, drive steady `/access/` load and sample the
shared Postgres (BYOI namespace shown as `cost-byoi-infra`); 75 was the
observed peak for `costonprem_rbac` — budget `replicas × 25` as the ceiling
([budget](OPERATOR-SWAP.md#postgres-connection-budget-cost-8622)):

```bash
# load: copy scripts/loadtest/{loadtest,go_fixture}.py into a pod (stdin; no tar), then
python3 /tmp/loadtest.py --base-url http://<cr>-rbac-api:8080 --api-prefix /api/rbac/v1 \
  --org public --users alice --concurrency 150 --requests 400000
# sample while it runs
oc -n cost-byoi-infra exec deploy/postgresql -- psql -U postgres -c \
  "SELECT client_addr, count(*) FROM pg_stat_activity WHERE datname='costonprem_rbac' GROUP BY 1;"
oc -n cost-byoi-infra exec deploy/postgresql -- psql -U postgres -c 'SHOW max_connections;'
```

## 6. Verify Keycloak sync CronJob

```bash
oc -n cost-byoi get cronjob | grep keycloak
oc -n cost-byoi create job --from=cronjob/<cr>-rbac-keycloak-sync keycloak-sync-manual
oc -n cost-byoi logs job/keycloak-sync-manual     # principals upserted/pruned
```

## 7. Roll back (proves the swap is non-destructive)

```bash
oc -n cost-byoi patch costmanagementserviceconfig $CR --type=merge \
  -p '{"spec":{"rbac":{"backend":""}}}'
# Rollback must ALSO restore the image (backend:"" alone keeps the Go image
# with a gunicorn command → CreateContainerError):
oc -n cost-byoi patch costmanagementserviceconfig $CR --type=merge \
  -p '{"spec":{"rbac":{"image":{"repository":"quay.io/martin_povolny/insights-rbac","tag":"crc-arm64"}}}}'
oc -n cost-byoi rollout status deployment/<cr>-rbac-api
# Django stack (incl. worker) returns; same costonprem_rbac database.

Verified live 2026-11-06 (both directions). Caveats found while testing:

* After rollback, Mini-era groups/policies (e.g. the test `CI Test Admin`
  group) are **invisible, not deleted**. Mini and Django use disjoint table
  sets in the same `costonprem_rbac` database (Mini: `groups`, `policies`,
  `roles`, …; Django: `management_*` / `api_*`), so neither side's
  migrate/seed/sync can touch the other's rows. Django's `manage.py seeds`
  (run by the rollback migration Job) only re-seeds its own tables, and its
  role/permission prune is date-gated off by default. Rollback serves
  Django's own frozen pre-flip state; Mini's tables stay intact (re-flipping
  forward on 2026-11-07 found the Mini-era state unchanged). Live symptom:
  Django `/access/` returned `aws.account:*` + `openshift.cluster:*` (public
  Default-access viewers) instead of the Go-seeded `cost-management:*:*` —
  Django-era defaults, not data loss. **Re-running bootstrap is not needed**
  to recover from a rollback; it only matters when Mini tables are fresh
  (new cluster/DB). Django-era custom groups/roles do not carry into Mini
  (see [OPERATOR-SWAP §7](OPERATOR-SWAP.md#7-upgrade--rollback-note)).
  **Resolution (2026-11-19):** Not accepted as docs-only — tracked in
  [COST-8621](https://redhat.atlassian.net/browse/COST-8621).
  **Resolution (2026-11-27):** COST-8621 root-caused as non-destructive
  divergence (the earlier "seeds prunes Go-created groups/policies" reading
  was a misdiagnosis). Decision: no coexistence code; docs corrected.
* That same test exposed a real Go parity gap (fixed in rbac-mini):
  Django auto-includes the **public** tenant's platform-default groups in
  every `/access/` call, plus admin_default groups for org admins.
  **Resolution (2026-11-19):** Fixed in rbac-mini; current behavior also in
  AGENTS.md / GUIDE.md. No further tracking.
* Test-only rows (org `99999` tenant `org99999`, principal `testlive`) remain
  in `costonprem_rbac`; harmless, no cleanup job exists for them.
  **Resolution (2026-11-19):** Lab hygiene only; no product Jira.
```

## 2026-11-07: principal profiles and the RBAC UI (v0.3.3)

Repeated the flip on CRC to validate COST-8167 end to end
(`backend: go`, `quay.io/martin_povolny/rbac-go:v0.3.3`).

Keycloak sync client prerequisites found on this cluster — the
`rbac-keycloak-sync` service account had no roles, so the first CronJob run
failed with `401 Unauthorized`:

* Realm-management client roles: `view-realm`, `view-users`, `query-groups`.
* Client scopes `roles` (emits `resource_access` claims) and `kc-admin-api`
  (adds the admin-API audience). Without these the service-account token has
  no role claims and Keycloak rejects `/admin/realms/<realm>/…` with 401,
  even though the role mappings exist.

Seed fixes needed for the UI:

* The public `Default admin access` group now exists and the two seeded roles
  are `admin_default`, so an org admin with no explicit group gets
  `cost-management:*:*` and `sources:*:*` from `/access/`.
* The granular permission catalog is seeded, so the role wizard
  (`allowed_only=true&exclude_globals=true`) lists permissions and custom
  roles can be created.
* `SYNC_GROUP` defaults to empty. The operator CronJob sets no value, so the
  previous `CI Test Admin` default failed every sync with `unknown group`.

Verified through the UI route `https://cost-management-ui-cost-byoi.apps-crc.testing`
as Keycloak user `admin` (realm role `org-admin`, password `admin`):

| Check | Result |
|---|---|
| Users list | `admin`, Active, Org. Administrator Yes, `admin@test.com`, names Admin/User |
| `?usernames=admin` detail | same row, `meta.count=1` (200) |
| `/access/?application=cost-management` | `cost-management:*:*` |
| `/access/?application=sources` | `sources:*:*` |
| Roles | list, create custom role, read access, delete |
| Groups | create, add member, assign role, member/role lists, delete |
| Permissions | `exclude_globals=true` returns 12 entries; options return `cost-management,sources` |
| Keycloak sync CronJob | manual job succeeds; principal `admin` has email, names, Keycloak id, `is_org_admin=1`, `is_active=1` |

### Data source for the RBAC resource-definition dropdowns

The role wizard's "Define Cost Management resources" dropdowns are fed by
koku, not rbac-mini. On a fresh cluster koku has no tenant schema (`org<org_id>`)
and `/api/cost-management/v1/resource-types/` returns an empty page; the
schema is created when the first source is added.

Install the metrics operator and let it create the source:

```bash
# OLM: package costmanagement-metrics-operator, channel stable, redhat-operators
# (OwnNamespace in costmanagement-metrics-operator)
```

`CostManagementMetricsConfig` used on CRC:

```yaml
spec:
  api_url: https://cost-management-gateway-cost-byoi.apps-crc.testing
  authentication:
    type: service-account
    secret_name: cost-mgmt-operator-auth   # client_id/client_secret of cost-management-operator
    token_url: https://keycloak-keycloak.apps-crc.testing/realms/kubernetes/protocol/openid-connect/token
  upload:
    ingress_path: /api/ingress/v1/upload
    upload_cycle: 30
    upload_toggle: true
    validate_cert: false
  prometheus_config:
    service_address: https://thanos-querier.openshift-monitoring.svc:9091
    skip_tls_verification: false
    collect_previous_data: true
  source:
    sources_path: /api/cost-management/v1/
    create_source: true
    check_cycle: 1440
    name: crc-cost-management
```

Prerequisites that were needed:

* A CMMO principal in rbac-mini bound to **Sources administrator**. At the
  time of this run that was the gateway username `cost-mgmt-operator`
  ([COST-8231](https://redhat.atlassian.net/browse/COST-8231)). Since
  [COST-8706](https://redhat.atlassian.net/browse/COST-8706) it is the typed
  service account `service-account-<clientId>` (for example
  `service-account-cost-management-operator`), which the operator bootstraps
  from `spec.rbac.reportingClients`. By hand:
  `rbac-mini bootstrap --org … --users service-account-cost-management-operator`.
  Do **not** rely on Keycloak `org-admin` on the CMMO SA for least-privilege.
* The gateway must accept the Keycloak token and mint `x-rh-identity` for it.
* Object storage: the MinIO community image is no longer pullable, so the
  `minio` Deployment in `cost-byoi-infra` was replaced with SeaweedFS S3 on the
  same service/port (`weed server -s3 -s3.port=9000`). Lab-only.
* Kafka authorization (`simple`) was removed so the ingress/listener can use
  anonymous PLAINTEXT. Lab-only.

Result after the first upload: six OCP CSVs processed into `org1234567`, and
`/resource-types/` returned `openshift.cluster=1`, `openshift.node=1`,
`openshift.project=54`, `settings=1`. AWS/GCP/Azure rows stay empty because
the on-prem sources API only registers `openshift` source types.

rbac-mini (`rbac-go` tag `v0.3.6`) added `modified`; `v0.3.7` adds `created`, so both timestamps are now on roles and groups
(including group roles and user-detail role rows), so the "Last modified"
columns render dates instead of "Invalid date"/"—".

## Notes

- Same `costonprem_rbac` database throughout; Go tables coexist with Django
  tables; nothing is dropped on either flip.
- [scripts/flush-rbac-cache.sh](https://github.com/project-koku/koku-service-operator/blob/main/scripts/flush-rbac-cache.sh) only affects koku-side cache now.
- Packaged seed parity: Mini seeds Cost Price List Administrator/Viewer
  ([COST-8619](https://redhat.atlassian.net/browse/COST-8619)) and Cost
  OpenShift Viewer ([COST-8184](https://redhat.atlassian.net/browse/COST-8184));
  Cost Cloud Viewer stays omitted (see
  [OPERATOR-SWAP.md §1](OPERATOR-SWAP.md#1-open-decisions-still-relevant)).
  Remaining note: `main` flag polish is in-repo only — the operator image
  embeds the rbac-mini commit SHA; compare that pin to Mini `main` rather
  than opening a ticket.
