#!/usr/bin/env bash
# Multi-org / multi-group realism stage (COST-8626): measure GET /access/ on a database
# with many tenants instead of one, and compare it with single-org rows recorded in the
# SAME session on the SAME host (host and Docker state are the controlled variables).
#
# Measured configurations, all against the rbac-go image built from this checkout:
#   single-org     the default fixture (`rbac-go bootstrap`: 1 org, 1 group, 100 users)
#   control-1org   go_fixture.py with ONE org (groups/principals per org as below). Same
#                  generator, grants and result shape as the multi-org run, so
#                  (control-1org -> go) isolates the data volume from the fixture shape.
#                  Skip with CONTROL_1ORG=0.
#   go             go_fixture.py with MULTI_ORGS x GROUPS_PER_ORG x PRINCIPALS_PER_ORG
#                  (defaults 1000 x 10 x 10), ADMIN_FRACTION org admins, ANALYZE'd
#
# Each configuration gets its own up-go.sh (database dropped and rebuilt), RUNS runs and
# sample responses. After the multi-org seed, `go_fixture.py verify` checks that a spread
# of identities see exactly their own org's grants. Historical baseline/go and go-pool/go
# rows (recorded on other hardware) are added to the report as labelled cross-host context.
# The prime pass walks every identity once per run (~10k sequential requests for 1000 x 10),
# which is expected to take a minute or more.
#
# Usage: STAGE=multi-org scripts/loadtest/multi-org-stage.sh
set -euo pipefail
: "${STAGE:=multi-org}"
export STAGE
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

if [ "$STAGE" = baseline ]; then
  echo "STAGE must not be 'baseline'; results/baseline/ is never rewritten" >&2
  exit 2
fi

MULTI_ORGS="${MULTI_ORGS:-1000}"
VERIFY_SAMPLE="${VERIFY_SAMPLE:-300}"
CONTROL_1ORG="${CONTROL_1ORG:-1}"
mkdir -p "$RESULTS_DIR"

# The knobs the report text and the multi-org steps use; the other configurations override
# them per command below.
export ORG_COUNT="$MULTI_ORGS" FIXTURE=generated

# REPORT_ONLY=1 re-renders REPORT.md and report.svg from the runs already recorded (no containers touched).
if [ "${REPORT_ONLY:-0}" != 1 ]; then
  # Always from the same Postgres container (max_connections applied, network attached).
  "$LOADTEST_DIR/up-baseline.sh"

  # record_sample <label> <username> <is_admin True|False>: what GET /access/ answers for one
  # identity of the org $ORG_ID, kept as evidence of the response shape (empty or populated)
  # each configuration was measured with.
  record_sample() {
    local header
    header="$(python3 -c "import sys; sys.path.insert(0, '$LOADTEST_DIR'); import loadtest; print(loadtest.identity_header('$ORG_ID', '$2', $3))")"
    curl -fsS --max-time 10 -H "X-Rh-Identity: $header" \
      "http://127.0.0.1:$GO_PORT$GO_PREFIX/access/?application=$APPLICATION&limit=$LIMIT" \
      >"$RESULTS_DIR/access-sample-$1.json"
  }

  # Each up-go.sh / measure.sh below is a fresh process that sources env.sh, so the fixture
  # knobs are passed as environment overrides rather than by editing this shell's state.
  echo "=== single-org reference (default fixture), same host"
  ORG_COUNT=1 FIXTURE=bootstrap REBUILD=1 "$LOADTEST_DIR/up-go.sh"
  record_sample single-org loaduser-0 False
  ORG_COUNT=1 FIXTURE=bootstrap "$LOADTEST_DIR/measure.sh" single-org "$GO_PORT" "$GO_PREFIX"

  if [ "$CONTROL_1ORG" = 1 ]; then
    echo "=== control: generated fixture, one org"
    ORG_COUNT=1 FIXTURE=generated "$LOADTEST_DIR/up-go.sh"
    record_sample control-1org "loaduser-$ORG_ID-0" False
    ORG_COUNT=1 FIXTURE=generated "$LOADTEST_DIR/measure.sh" control-1org "$GO_PORT" "$GO_PREFIX"
  fi

  echo "=== multi-org: $MULTI_ORGS orgs x $GROUPS_PER_ORG groups x $PRINCIPALS_PER_ORG principals"
  "$LOADTEST_DIR/up-go.sh"
  record_sample go-nonadmin "loaduser-$ORG_ID-0" False
  record_sample go-admin "loaduser-$ORG_ID-1" True
  {
    echo "rows after seeding (database rbacgo):"
    for t in tenants principals groups group_principals policies policy_roles roles permissions access resource_definitions; do
      printf '  %-22s %s\n' "$t" "$(docker exec "$PG_CONTAINER" psql -U postgres -d rbacgo -tAc "SELECT COUNT(*) FROM $t")"
    done
    echo "inactive principals: $(docker exec "$PG_CONTAINER" psql -U postgres -d rbacgo -tAc "SELECT COUNT(*) FROM principals WHERE is_active = 0")"
    echo "org admins:          $(docker exec "$PG_CONTAINER" psql -U postgres -d rbacgo -tAc "SELECT COUNT(*) FROM principals WHERE is_org_admin = 1")"
  } >"$RESULTS_DIR/fixture-counts.txt"
  cat "$RESULTS_DIR/fixture-counts.txt"

  # Tenant isolation under volume: a spread of identities (admins, non-admins, inactive)
  # must see exactly their own org's grants. Fails the stage on any mismatch.
  python3 "$LOADTEST_DIR/go_fixture.py" verify --base-url "http://localhost:$GO_PORT" \
    --api-prefix "$GO_PREFIX" --orgs "$ORG_COUNT" --groups "$GROUPS_PER_ORG" \
    --principals "$PRINCIPALS_PER_ORG" --admin-fraction "$ADMIN_FRACTION" --org-base "$ORG_ID" \
    --application "$APPLICATION" --sample "$VERIFY_SAMPLE" | tee "$RESULTS_DIR/verify.txt"

  "$LOADTEST_DIR/measure.sh" go "$GO_PORT" "$GO_PREFIX"

  # Order check: the configurations run one after another, so measure the control once more
  # after the multi-org run. If it matches the first control run, the multi-org delta is not
  # drift (thermal state, page cache, host load) accumulated over the session.
  if [ "$CONTROL_1ORG" = 1 ]; then
    echo "=== order check: control again, after multi-org"
    ORG_COUNT=1 FIXTURE=generated "$LOADTEST_DIR/up-go.sh"
    ORG_COUNT=1 FIXTURE=generated "$LOADTEST_DIR/measure.sh" order-check "$GO_PORT" "$GO_PREFIX"
  fi

  HOST="$(uname -sm)"
  "$LOADTEST_DIR/capture-env.sh"
  {
    echo
    echo "stage configurations (same session, same host and Docker; one image built from the checkout above):"
    echo "  single-org:   default fixture (rbac-go bootstrap): 1 org ($ORG_ID), 1 group, $USER_COUNT users"
    if [ "$CONTROL_1ORG" = 1 ]; then
      echo "  control-1org: go_fixture.py, 1 org ($ORG_ID) x $GROUPS_PER_ORG groups x $PRINCIPALS_PER_ORG principals, admin=${ADMIN_PERCENT}%"
      echo "  order-check:  control-1org configuration measured again after the multi-org run (drift check)"
    fi
    echo "  go:           go_fixture.py, $ORG_COUNT orgs x $GROUPS_PER_ORG groups x $PRINCIPALS_PER_ORG principals, admin=${ADMIN_PERCENT}%, ANALYZE before measuring"
    echo "  baseline/go, go-pool/go: historical rows from other stages, recorded on other hardware (see their ENV.txt)"
  } >>"$RESULTS_DIR/ENV.txt"
  # The configuration this stage was measured with, so REPORT_ONLY=1 re-renders
  # with the labels, conditions and host that were actually recorded.
  {
    printf 'ORG_COUNT=%q\n' "$ORG_COUNT"
    printf 'GROUPS_PER_ORG=%q\n' "$GROUPS_PER_ORG"
    printf 'PRINCIPALS_PER_ORG=%q\n' "$PRINCIPALS_PER_ORG"
    printf 'USER_COUNT=%q\n' "$USER_COUNT"
    printf 'CONCURRENCY=%q\n' "$CONCURRENCY"
    printf 'REQUESTS=%q\n' "$REQUESTS"
    printf 'RUNS=%q\n' "$RUNS"
    printf 'CONTROL_1ORG=%q\n' "$CONTROL_1ORG"
    printf 'ADMIN_PERCENT=%q\n' "$ADMIN_PERCENT"
    printf 'HOST=%q\n' "$HOST"
  } >"$RESULTS_DIR/stage-config.sh"
fi

# Labels, conditions and host come from the recorded configuration when
# re-rendering: a REPORT_ONLY run with different knobs (or on another host)
# must not mislabel the recorded rows.
if [ "${REPORT_ONLY:-0}" = 1 ]; then
  if [ -f "$RESULTS_DIR/stage-config.sh" ]; then
    source "$RESULTS_DIR/stage-config.sh"
  else
    echo "warning: $RESULTS_DIR/stage-config.sh not found; labelling with the current environment" >&2
    HOST="$(uname -sm)"
  fi
fi

# Control rows are only reported when they were measured: with CONTROL_1ORG=0
# the control and order-check groups are dropped, so stale run files from an
# earlier session cannot appear as same-session rows.
report_groups=(
  --group "go=multi-org $ORG_COUNT""x$GROUPS_PER_ORG""x$PRINCIPALS_PER_ORG"
)
if [ "$CONTROL_1ORG" = 1 ]; then
  report_groups+=(
    --group "control-1org=control 1x$GROUPS_PER_ORG""x$PRINCIPALS_PER_ORG"
    --group "order-check=control re-run"
  )
fi
report_groups+=(
  --group "single-org=single-org 1x1x$USER_COUNT"
  --group "baseline/go=baseline M1 x-host"
  --group "go-pool/go=go-pool M1 x-host"
)

if [ "$CONTROL_1ORG" = 1 ]; then
  first_rows="four"
  recorded_rows='`multi-org`, `control`, `control re-run` and `single-org`'
  control_bullets='* `control`: the generated fixture with one org; same generator and grants as multi-org.
* `control re-run`: the `control` configuration measured again after the multi-org run;
  if it matches `control`, the multi-org delta is not drift accumulated over the session.
'
else
  first_rows="two"
  recorded_rows='`multi-org` and `single-org`'
  control_bullets=''
fi

python3 "$LOADTEST_DIR/report.py" --results-dir "$RESULTS_DIR" "${report_groups[@]}" \
  --subtitle "C$CONCURRENCY, $REQUESTS requests per run, median of $RUNS runs. First $first_rows rows: one session on $HOST; last two (x-host): other hardware, context only" \
  --intro "## Same-host comparison (primary)

Rows $recorded_rows were recorded in one session on this host
($HOST, see ENV.txt) with the same image, concurrency ($CONCURRENCY), requests per run
($REQUESTS) and runs ($RUNS). Compare these with each other.

* \`single-org\`: the default fixture (1 org, 1 group, $USER_COUNT users).
$control_bullets* \`multi-org\`: the generated fixture with $ORG_COUNT orgs.

## Cross-host context only

Rows \`baseline M1 x-host\` (stage \`baseline\`, label \`go\`) and \`go-pool M1 x-host\` (stage \`go-pool\`,
label \`go\`) come from results recorded on Apple M1 Max (Darwin
arm64, Docker Desktop). They are shown for orientation; differences from the same-host rows
mix hardware with data shape and are not a measurement of either.

## Results
"
