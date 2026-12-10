package store_test

import (
	"database/sql"
	"strings"
	"testing"

	"rbac-go/internal/store"
	"rbac-go/internal/testdb"
)

// TestMigrateSchemaVersionGuard runs the stamp + refuse-newer contract on the
// suite's backend (SQLite by default, Postgres when RBAC_TEST_POSTGRES is
// set), so both dialects of the portable stamping SQL are exercised.
func TestMigrateSchemaVersionGuard(t *testing.T) {
	db := testdb.Open(t) // already migrated once

	read := func() []int { return storedVersions(t, db) }

	if got := read(); len(got) != 1 || got[0] != store.SchemaVersion {
		t.Fatalf("stamp = %v, want [%d]", got, store.SchemaVersion)
	}
	if err := store.Migrate(db); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if got := read(); len(got) != 1 || got[0] != store.SchemaVersion {
		t.Fatalf("stamp after second Migrate = %v, want [%d]", got, store.SchemaVersion)
	}

	if _, err := db.Exec(`UPDATE schema_version SET version = ?`, store.SchemaVersion+1); err != nil {
		t.Fatalf("stamp newer: %v", err)
	}
	err := store.Migrate(db)
	if err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Migrate against newer schema: err = %v, want 'newer' error", err)
	}
	if got := read(); len(got) != 1 || got[0] != store.SchemaVersion+1 {
		t.Errorf("stamp after refusal = %v, want [%d]", got, store.SchemaVersion+1)
	}
}

func TestMigrateAddsReportingBindingsWithoutChangingLegacyPrincipals(t *testing.T) {
	db := testdb.Open(t)
	for _, query := range []string{
		`DROP TABLE reporting_accounts`,
		`UPDATE schema_version SET version = 2`,
		`INSERT INTO tenants(id, org_id, tenant_name) VALUES (42, 'migration-org', 'migration-tenant')`,
		`INSERT INTO principals(uuid, username, type, service_account_id, tenant_id)
			VALUES ('legacy-principal', 'cmmo-legacy', 'service-account', 'cmmo-client', 42)`,
	} {
		if _, err := db.Exec(query); err != nil {
			t.Fatalf("prepare version 2 schema: %v", err)
		}
	}

	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate version 2 schema: %v", err)
	}
	if got := storedVersions(t, db); len(got) != 1 || got[0] != store.SchemaVersion {
		t.Fatalf("stamp = %v, want [%d]", got, store.SchemaVersion)
	}

	var clientID string
	var active, bindingCount int
	err := db.QueryRow(`SELECT service_account_id, is_active, COUNT(reporting_accounts.principal_id)
		FROM principals LEFT JOIN reporting_accounts ON reporting_accounts.principal_id = principals.id
		WHERE principals.uuid = 'legacy-principal' GROUP BY service_account_id, is_active`).
		Scan(&clientID, &active, &bindingCount)
	if err != nil || clientID != "cmmo-client" || active != 1 || bindingCount != 0 {
		t.Fatalf("legacy client = %q, active = %d, typed bindings = %d, err = %v", clientID, active, bindingCount, err)
	}
}

func storedVersions(t *testing.T, db *store.DB) []int {
	t.Helper()
	rows, err := db.Query(`SELECT version FROM schema_version ORDER BY id`)
	if err != nil {
		t.Fatalf("select schema_version: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate schema_version: %v", err)
	}
	return out
}

// TestStampNeverLowersNewerVersion: an older binary that passed the guard,
// then lost a race to a newer binary's stamp, must neither lower the stamp
// nor report success.
func TestStampNeverLowersNewerVersion(t *testing.T) {
	db := testdb.Open(t)
	if _, err := db.Exec(`UPDATE schema_version SET version = ?`, store.SchemaVersion+1); err != nil {
		t.Fatalf("stamp newer: %v", err)
	}
	err := store.StampSchemaVersion(db)
	if err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("stamp against newer version: err = %v, want 'newer' error", err)
	}
	if got := storedVersions(t, db); len(got) != 1 || got[0] != store.SchemaVersion+1 {
		t.Errorf("stamp after refusal = %v, want [%d] (never lowered)", got, store.SchemaVersion+1)
	}
}

// TestMigrateCreatesAccessJoinIndexes: the multi-org load-test stage
// (COST-8626) showed that without indexes on the three join columns
// access.Query filters through, every request sequential-scans whole tables
// on a multi-tenant database (about 2.5x throughput loss at 1000 orgs).
// Migrate must create them, on the right table and column, on both dialects.
func TestMigrateCreatesAccessJoinIndexes(t *testing.T) {
	db := testdb.Open(t) // already migrated

	want := []struct{ index, table, column string }{
		{"idx_group_principals_principal", "group_principals", "principal_id"},
		{"idx_policies_group", "policies", "group_id"},
		{"idx_access_role", "access", "role_id"},
	}
	for _, w := range want {
		var table, column string
		switch db.Driver {
		case store.DriverSQLite:
			// sqlite_master names the indexed table, PRAGMA index_info the
			// indexed columns. The index name is a compile-time constant, so
			// interpolating it into the PRAGMA is safe.
			if err := db.QueryRow(`SELECT tbl_name FROM sqlite_master WHERE type = 'index' AND name = ?`,
				w.index).Scan(&table); err != nil {
				t.Fatalf("index %s: %v", w.index, err)
			}
			column = sqliteIndexFirstColumn(t, db, w.index)
		case store.DriverPostgres:
			// current_schema() keeps the lookup off same-named indexes in
			// other schemas; indrelid is the indexed table, indkey[0] the
			// first indexed column.
			err := db.QueryRow(`
				SELECT t.relname, a.attname
				FROM pg_index i
				JOIN pg_class idx ON idx.oid = i.indexrelid
				JOIN pg_namespace n ON n.oid = idx.relnamespace
				JOIN pg_class t ON t.oid = i.indrelid
				JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = i.indkey[0]
				WHERE n.nspname = current_schema() AND idx.relname = ?`, w.index).Scan(&table, &column)
			if err != nil {
				t.Fatalf("index %s: %v", w.index, err)
			}
		default:
			t.Fatalf("unsupported driver %q", db.Driver)
		}
		if table != w.table || column != w.column {
			t.Errorf("index %s is on %s(%s), want %s(%s)", w.index, table, column, w.table, w.column)
		}
	}
}

// sqliteIndexFirstColumn returns the first indexed column of a SQLite index.
func sqliteIndexFirstColumn(t *testing.T, db *store.DB, index string) string {
	t.Helper()
	rows, err := db.Query(`PRAGMA index_info(` + index + `)`)
	if err != nil {
		t.Fatalf("pragma index_info(%s): %v", index, err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		t.Fatalf("index %s has no columns", index)
	}
	var seq int
	var cid sql.NullInt64
	var name sql.NullString
	if err := rows.Scan(&seq, &cid, &name); err != nil {
		t.Fatalf("index %s columns: %v", index, err)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return name.String
}

// TestStampRaisesOlderVersion: the monotonic UPDATE still converges an older
// stamp (and a stray duplicate row) up to this binary's version.
func TestStampRaisesOlderVersion(t *testing.T) {
	db := testdb.Open(t)
	if _, err := db.Exec(`UPDATE schema_version SET version = 0`); err != nil {
		t.Fatalf("stamp older: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO schema_version (version) VALUES (0)`); err != nil {
		t.Fatalf("duplicate row: %v", err)
	}
	if err := store.StampSchemaVersion(db); err != nil {
		t.Fatalf("stamp: %v", err)
	}
	got := storedVersions(t, db)
	if len(got) != 2 {
		t.Fatalf("schema_version rows = %v, want exactly 2 (stamp must not delete rows)", got)
	}
	for i, v := range got {
		if v != store.SchemaVersion {
			t.Errorf("row %d version = %d, want %d", i, v, store.SchemaVersion)
		}
	}
}
