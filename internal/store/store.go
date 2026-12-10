package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// TimestampLayout is fixed-width so TEXT columns sort chronologically on both
// SQLite and Postgres. time.Parse(time.RFC3339, ...) reads it.
const TimestampLayout = "2006-01-02T15:04:05.000000000Z"

// Now returns the UTC timestamp format stored in TEXT columns.
func Now() string {
	return time.Now().UTC().Format(TimestampLayout)
}

// NewUUID returns a random v4 UUID string (DB stores UUIDs as TEXT).
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	dst := make([]byte, 36)
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:], b[10:])
	return string(dst)
}

// SchemaVersion is the schema revision this binary understands. Bump it with
// every schema change; Migrate refuses to run against a database stamped with
// a higher version (forward-only, see OPERATOR-SWAP §7).
// v2: access join-column indexes — group_principals(principal_id),
// policies(group_id), access(role_id) — whose absence cost about 2.5x
// throughput on multi-tenant databases (COST-8626 multi-org stage).
const SchemaVersion = 3

// schemaVersionTable is the single-row version stamp. It is part of Schema,
// but Migrate also creates it first so the version can be read before any
// other DDL runs.
const schemaVersionTable = `
CREATE TABLE IF NOT EXISTS schema_version (
  id INTEGER PRIMARY KEY,
  version INTEGER NOT NULL
);
`

// Schema is the portable DDL for the v1 tables and schema version stamp.
// Types are restricted to INTEGER / TEXT so the same statements run on
// SQLite (dev/test) and Postgres (prod DDL adds SERIAL equivalents
// separately). No DISTINCT ON, no JSON operators, no expression indexes.
const Schema = schemaVersionTable + `
CREATE TABLE IF NOT EXISTS tenants (
  id INTEGER PRIMARY KEY,
  org_id TEXT NOT NULL UNIQUE,
  tenant_name TEXT NOT NULL,
  account_id TEXT,
  ready INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS principals (
  id INTEGER PRIMARY KEY,
  uuid TEXT NOT NULL UNIQUE,
  username TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'user',
  service_account_id TEXT,
  user_id TEXT,
  email TEXT,
  first_name TEXT,
  last_name TEXT,
  is_org_admin INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1,
  cross_account INTEGER NOT NULL DEFAULT 0,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  UNIQUE (username, tenant_id)
);
CREATE TABLE IF NOT EXISTS reporting_accounts (
  principal_id INTEGER NOT NULL UNIQUE REFERENCES principals(id) ON DELETE CASCADE,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  active_client_id TEXT,
  UNIQUE (tenant_id, issuer, subject),
  UNIQUE (tenant_id, active_client_id)
);
CREATE TABLE IF NOT EXISTS groups (
  id INTEGER PRIMARY KEY,
  uuid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT,
  platform_default INTEGER NOT NULL DEFAULT 0,
  system INTEGER NOT NULL DEFAULT 0,
  admin_default INTEGER NOT NULL DEFAULT 0,
  created TEXT,
  modified TEXT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  UNIQUE (name, tenant_id)
);
CREATE TABLE IF NOT EXISTS roles (
  id INTEGER PRIMARY KEY,
  uuid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  description TEXT,
  system INTEGER NOT NULL DEFAULT 0,
  platform_default INTEGER NOT NULL DEFAULT 0,
  admin_default INTEGER NOT NULL DEFAULT 0,
  created TEXT,
  modified TEXT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  UNIQUE (name, tenant_id)
);
CREATE TABLE IF NOT EXISTS permissions (
  id INTEGER PRIMARY KEY,
  application TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  verb TEXT NOT NULL,
  permission TEXT NOT NULL UNIQUE,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS group_principals (
  group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, principal_id)
);
CREATE TABLE IF NOT EXISTS policies (
  id INTEGER PRIMARY KEY,
  uuid TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  group_id INTEGER REFERENCES groups(id) ON DELETE CASCADE,
  system INTEGER NOT NULL DEFAULT 0,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  UNIQUE (name, tenant_id)
);
CREATE TABLE IF NOT EXISTS policy_roles (
  policy_id INTEGER NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, role_id)
);
CREATE TABLE IF NOT EXISTS access (
  id INTEGER PRIMARY KEY,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS resource_definitions (
  id INTEGER PRIMARY KEY,
  access_id INTEGER NOT NULL REFERENCES access(id) ON DELETE CASCADE,
  attribute_filter TEXT NOT NULL DEFAULT '{}',
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_principals_tenant ON principals(tenant_id);
CREATE INDEX IF NOT EXISTS idx_groups_tenant ON groups(tenant_id);
CREATE INDEX IF NOT EXISTS idx_policies_tenant ON policies(tenant_id);
CREATE INDEX IF NOT EXISTS idx_roles_tenant ON roles(tenant_id);
CREATE INDEX IF NOT EXISTS idx_permissions_app ON permissions(application);
CREATE INDEX IF NOT EXISTS idx_access_tenant ON access(tenant_id);
CREATE INDEX IF NOT EXISTS idx_resdef_access ON resource_definitions(access_id);
CREATE INDEX IF NOT EXISTS idx_group_principals_principal ON group_principals(principal_id);
CREATE INDEX IF NOT EXISTS idx_policies_group ON policies(group_id);
CREATE INDEX IF NOT EXISTS idx_access_role ON access(role_id);
`

// Driver names.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

// DB wraps sql.DB with its dialect so every query is rebound to the right
// placeholder style at the call site (SPEC §3).
type DB struct {
	*sql.DB
	Driver string
}

// Tx wraps sql.Tx with its dialect.
type Tx struct {
	*sql.Tx
	driver string
}

// Exec rebounds placeholders for the dialect.
func (db *DB) Exec(query string, args ...any) (sql.Result, error) {
	return db.DB.Exec(Rebind(db.Driver, query), args...)
}

// Query rebounds placeholders for the dialect.
func (db *DB) Query(query string, args ...any) (*sql.Rows, error) {
	return db.DB.Query(Rebind(db.Driver, query), args...)
}

// QueryRow rebounds placeholders for the dialect.
func (db *DB) QueryRow(query string, args ...any) *sql.Row {
	return db.DB.QueryRow(Rebind(db.Driver, query), args...)
}

// Begin starts a dialect-aware transaction.
func (db *DB) Begin() (*Tx, error) {
	tx, err := db.DB.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{Tx: tx, driver: db.Driver}, nil
}

// Exec rebounds placeholders for the dialect.
func (tx *Tx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.Tx.Exec(Rebind(tx.driver, query), args...)
}

// Query rebounds placeholders for the dialect.
func (tx *Tx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.Query(Rebind(tx.driver, query), args...)
}

// QueryRow rebounds placeholders for the dialect.
func (tx *Tx) QueryRow(query string, args ...any) *sql.Row {
	return tx.Tx.QueryRow(Rebind(tx.driver, query), args...)
}

// OpenSQLite opens a SQLite DB (file or :memory:) with FK enforcement.
// Single connection: :memory: databases are per-connection.
func OpenSQLite(dsn string) (*DB, error) {
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &DB{DB: raw, Driver: DriverSQLite}, nil
}

// Postgres pool sizing. database/sql keeps only 2 idle connections by default,
// so at concurrency 20 every burst closed and reopened connections. Keep the
// idle pool at the open limit so steady traffic reuses connections.
const (
	postgresMaxOpenConns    = 25
	postgresMaxIdleConns    = 25
	postgresConnMaxIdleTime = 5 * time.Minute
	postgresConnMaxLifetime = 30 * time.Minute
)

// OpenPostgres opens a Postgres DB (pgx stdlib, $n placeholders via Rebind).
func OpenPostgres(dsn string) (*DB, error) {
	raw, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	raw.SetMaxOpenConns(postgresMaxOpenConns)
	raw.SetMaxIdleConns(postgresMaxIdleConns)
	raw.SetConnMaxIdleTime(postgresConnMaxIdleTime)
	raw.SetConnMaxLifetime(postgresConnMaxLifetime)
	return &DB{DB: raw, Driver: DriverPostgres}, nil
}

// SchemaPostgres is Schema with auto-increment PKs; everything else is
// identical on purpose so both dialects behave the same.
var SchemaPostgres = postgresDDL(Schema)

func postgresDDL(ddl string) string {
	return strings.ReplaceAll(ddl, "INTEGER PRIMARY KEY", "BIGSERIAL PRIMARY KEY")
}

// checkSchemaVersion creates the schema_version table (a no-op when it
// exists) and refuses a database stamped by a newer binary. It runs before
// any other DDL so a refused run changes nothing. A missing stamp (database
// created before versioning) counts as version 0.
func checkSchemaVersion(db *DB) error {
	ddl := schemaVersionTable
	if db.Driver == DriverPostgres {
		ddl = postgresDDL(ddl)
	}
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("create schema_version: %w", err)
	}
	// MAX tolerates a stray second row from two concurrent first-time stamps.
	var stamped int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&stamped); err != nil {
		return fmt.Errorf("read schema_version: %w", err)
	}
	if stamped > SchemaVersion {
		return fmt.Errorf("database schema version %d is newer than this binary (%d): "+
			"the operator image was rolled back — roll the operator image forward "+
			"or restore the database from a backup taken before the upgrade",
			stamped, SchemaVersion)
	}
	return nil
}

// stampSchemaVersion records SchemaVersion. Portable read-then-write: no
// upsert syntax, and the id is auto-assigned on both dialects. The UPDATE is
// monotonic (never lowers a stamp), and the stored version is re-checked
// afterwards: if a newer binary stamped while this one was migrating, this
// run fails instead of reporting success.
func stampSchemaVersion(db *DB) error {
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_version`).Scan(&rows); err != nil {
		return fmt.Errorf("read schema_version: %w", err)
	}
	var err error
	if rows == 0 {
		_, err = db.Exec(`INSERT INTO schema_version (version) VALUES (?)`, SchemaVersion)
	} else {
		_, err = db.Exec(`UPDATE schema_version SET version = ? WHERE version <= ?`, SchemaVersion, SchemaVersion)
	}
	if err != nil {
		return fmt.Errorf("stamp schema_version: %w", err)
	}
	return checkSchemaVersion(db)
}

// Migrate applies the portable schema and stamps SchemaVersion. Idempotent at
// equal versions; forward-only: it refuses a database stamped by a newer
// binary before applying anything.
func Migrate(db *DB) error {
	if err := checkSchemaVersion(db); err != nil {
		return err
	}
	schema := Schema
	if db.Driver == DriverPostgres {
		schema = SchemaPostgres
	}
	for _, stmt := range strings.Split(schema, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	// Backfill columns added after the initial schema for databases created
	// before them (CREATE TABLE IF NOT EXISTS never alters). Errors are
	// ignored: the only expected failure is "column already exists".
	backfills := []string{
		`ALTER TABLE roles ADD COLUMN description TEXT`,
		// Keycloak profile fields: the sync is the only component allowed to
		// read Keycloak, so the API serves them from here (SPEC §5).
		`ALTER TABLE principals ADD COLUMN email TEXT`,
		`ALTER TABLE principals ADD COLUMN first_name TEXT`,
		`ALTER TABLE principals ADD COLUMN last_name TEXT`,
		`ALTER TABLE principals ADD COLUMN is_org_admin INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE principals ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1`,
		// "Last modified" in the RBAC UI (groups, roles, user roles).
		`ALTER TABLE roles ADD COLUMN created TEXT`,
		`ALTER TABLE roles ADD COLUMN modified TEXT`,
		`ALTER TABLE groups ADD COLUMN created TEXT`,
		`ALTER TABLE groups ADD COLUMN modified TEXT`,
	}
	for _, stmt := range backfills {
		_, _ = db.Exec(stmt)
	}
	now := Now()
	for _, table := range []string{"roles", "groups"} {
		_, _ = db.Exec(`UPDATE `+table+` SET created=? WHERE created IS NULL OR created=''`, now)
		_, _ = db.Exec(`UPDATE `+table+` SET modified=? WHERE modified IS NULL OR modified=''`, now)
	}
	return stampSchemaVersion(db)
}
