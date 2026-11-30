#!/usr/bin/env bash
# Build (if missing), recreate the rbac-go database, migrate/seed/fixture, and start rbac-go.
# The database is dropped and recreated each time so seed and the fixture start clean.
# Fixture: `rbac-go bootstrap` (one org) by default; with ORG_COUNT>1 or FIXTURE=generated,
# go_fixture.py seeds ORG_COUNT x GROUPS_PER_ORG x PRINCIPALS_PER_ORG (see env.sh) and the
# database is ANALYZEd so the planner sees the multi-org statistics before any measurement.
# Set REBUILD=1 to rebuild the image from the rbac-go checkout.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

if [ "${REBUILD:-0}" = 1 ] || ! docker image inspect "$GO_IMAGE" >/dev/null 2>&1; then
  docker build -t "$GO_IMAGE" "$RBAC_GO_DIR"
fi

ensure_loadtest_network
ensure_on_loadtest_network "$PG_CONTAINER"

docker rm -f "$GO_CONTAINER" >/dev/null 2>&1 || true
docker exec "$PG_CONTAINER" psql -U postgres -q \
  -c "DROP DATABASE IF EXISTS rbacgo WITH (FORCE)" -c "CREATE DATABASE rbacgo"

go_run() {
  docker run --rm --network "$LOADTEST_NETWORK" \
    -e "DATABASE_URL=$GO_DATABASE_URL" --entrypoint /usr/local/bin/rbac-go "$GO_IMAGE" "$@"
}
go_run migrate
go_run seed
if [ "$FIXTURE" = generated ]; then
  python3 "$LOADTEST_DIR/go_fixture.py" sql --orgs "$ORG_COUNT" --groups "$GROUPS_PER_ORG" \
    --principals "$PRINCIPALS_PER_ORG" --admin-fraction "$ADMIN_FRACTION" --org-base "$ORG_ID" |
    docker exec -i "$PG_CONTAINER" psql -U postgres -d rbacgo -q -v ON_ERROR_STOP=1
  docker exec "$PG_CONTAINER" psql -U postgres -d rbacgo -qc "ANALYZE"
  echo "fixture: $ORG_COUNT orgs x $GROUPS_PER_ORG groups x $PRINCIPALS_PER_ORG principals (admin ${ADMIN_PERCENT}%), ANALYZE done"
else
  go_run bootstrap --org "$ORG_ID" --account "$ACCOUNT" --users "$USERS_CSV"
fi

# Bypass entrypoint.sh: it always migrates before serve. up-go already migrated
# above; skipping the second migrate lets the process bind :8080 immediately so
# the host published-port probe is not racing a multi-second migrate window.
docker run -d --name "$GO_CONTAINER" --network "$LOADTEST_NETWORK" \
  -p "$GO_PORT:8080" -e "DATABASE_URL=$GO_DATABASE_URL" \
  --entrypoint /usr/local/bin/rbac-go "$GO_IMAGE" \
  serve --addr :8080 >/dev/null

# Same HTTP 200 check as before; allow up to 120s like up-django for slow
# Docker Desktop / Rancher host-port publish lag after the process is listening.
if ! wait_until 120 "rbac-go" probe_app "$GO_PORT" "$GO_PREFIX"; then
  docker logs --tail 40 "$GO_CONTAINER" >&2
  exit 1
fi
echo "rbac-go up on :$GO_PORT (network $LOADTEST_NETWORK → $PG_NET_HOST:$PG_NET_PORT)"
