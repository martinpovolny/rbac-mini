package server

import (
	"net/http"
	"strings"
	"testing"

	"rbac-go/internal/store"
	"rbac-go/internal/testdb"
)

// grantRBAC gives username (org 100001) the listed permissions through the
// real chain principal -> group -> policy -> role -> access. withRD attaches
// a resource definition to every grant (a scoped, not unconditional, grant).
func grantRBAC(t *testing.T, db *store.DB, username string, withRD bool, perms ...string) {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("grantRBAC %q: %v", q, err)
		}
	}
	tenant := `(SELECT id FROM tenants WHERE org_id='100001')`
	exec(`INSERT INTO principals(uuid, username, is_active, tenant_id) VALUES('pu-` + username + `','` + username + `',1,` + tenant + `)`)
	exec(`INSERT INTO groups(uuid, name, created, modified, tenant_id) VALUES('g-` + username + `','grp-` + username + `','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',` + tenant + `)`)
	exec(`INSERT INTO group_principals(group_id, principal_id) VALUES(
		(SELECT id FROM groups WHERE uuid='g-` + username + `'),(SELECT id FROM principals WHERE uuid='pu-` + username + `'))`)
	exec(`INSERT INTO roles(uuid, name, created, modified, tenant_id) VALUES('r-` + username + `','role-` + username + `','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',` + tenant + `)`)
	exec(`INSERT INTO policies(uuid, name, group_id, tenant_id) VALUES('pol-` + username + `','pol-` + username + `',
		(SELECT id FROM groups WHERE uuid='g-` + username + `'),` + tenant + `)`)
	exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES(
		(SELECT id FROM policies WHERE uuid='pol-` + username + `'),(SELECT id FROM roles WHERE uuid='r-` + username + `'))`)
	for _, p := range perms {
		parts := strings.Split(p, ":")
		exec(`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
			VALUES(?,?,?,?,`+tenant+`) ON CONFLICT(permission) DO NOTHING`, parts[0], parts[1], parts[2], p)
		exec(`INSERT INTO access(role_id, permission_id, tenant_id) VALUES(
			(SELECT id FROM roles WHERE uuid='r-`+username+`'),(SELECT id FROM permissions WHERE permission=?),`+tenant+`)`, p)
		if withRD {
			exec(`INSERT INTO resource_definitions(access_id, attribute_filter, tenant_id) VALUES(
				(SELECT a.id FROM access a JOIN permissions pm ON pm.id=a.permission_id
					WHERE pm.permission=? AND a.role_id=(SELECT id FROM roles WHERE uuid='r-`+username+`')),
				'{"key":"rbac.group","operation":"equal","value":"x"}',`+tenant+`)`, p)
		}
	}
}

var (
	readGroups     = []string{"/api/rbac/v1/groups/", "/api/rbac/v1/groups/g-a/principals/", "/api/rbac/v1/groups/g-a/roles/"}
	readRoles      = []string{"/api/rbac/v1/roles/", "/api/rbac/v1/roles/r-a/", "/api/rbac/v1/roles/r-a/access/"}
	readPrincipals = []string{"/api/rbac/v1/principals/"}
	readPerms      = []string{"/api/rbac/v1/permissions/", "/api/rbac/v1/permissions/options/"}
)

func concat(sets ...[]string) []string {
	var out []string
	for _, s := range sets {
		out = append(out, s...)
	}
	return out
}

// TestRBACReadRequiresRBACPermission: reading RBAC data needs the matching
// rbac:<resource>:read grant (wildcards allowed); a grant for one resource
// opens only that resource.
func TestRBACReadRequiresRBACPermission(t *testing.T) {
	cases := []struct {
		name    string
		grants  []string
		allowed []string
	}{
		{"group:read", []string{"rbac:group:read"}, readGroups},
		{"role:read", []string{"rbac:role:read"}, readRoles},
		{"principal:read", []string{"rbac:principal:read"}, readPrincipals},
		{"permission:read", []string{"rbac:permission:read"}, readPerms},
		{"group:* wildcard verb", []string{"rbac:group:*"}, readGroups},
		{"*:read wildcard resource", []string{"rbac:*:read"}, concat(readGroups, readRoles, readPrincipals, readPerms)},
		{"*:* everything", []string{"rbac:*:*"}, concat(readGroups, readRoles, readPrincipals, readPerms)},
		{"no rbac grant", []string{"app:*:*"}, nil},
	}
	everything := concat(readGroups, readRoles, readPrincipals, readPerms)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := testdb.Open(t)
			seedAccess(t, db)
			grantRBAC(t, db, "reader", false, c.grants...)
			s := New(db)
			header := mint(t, "100001", "reader", false)
			allowed := map[string]bool{}
			for _, p := range c.allowed {
				allowed[p] = true
			}
			for _, p := range everything {
				rec := send(t, s, "GET", p, header, "")
				if allowed[p] && rec.Code == http.StatusForbidden {
					t.Errorf("GET %s = 403, want allowed (%s)", p, rec.Body)
				}
				if !allowed[p] && rec.Code != http.StatusForbidden {
					t.Errorf("GET %s = %d, want 403", p, rec.Code)
				}
			}
		})
	}
}

// TestRBACWriteNeedsWriteNotRead: read never implies write, and write never
// implies read.
func TestRBACWriteNeedsWriteNotRead(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	grantRBAC(t, db, "reader", false, "rbac:*:read")
	grantRBAC(t, db, "writer", false, "rbac:group:write", "rbac:role:write")
	s := New(db)
	reader := mint(t, "100001", "reader", false)
	writer := mint(t, "100001", "writer", false)

	for _, w := range writeRequests {
		if rec := send(t, s, w.method, w.path, reader, w.body); rec.Code != http.StatusForbidden {
			t.Errorf("read-only %s %s = %d, want 403", w.method, w.path, rec.Code)
		}
	}
	if rec := send(t, s, "POST", "/api/rbac/v1/groups/", writer, `{"name":"by-writer"}`); rec.Code != http.StatusCreated {
		t.Fatalf("group:write POST /groups/ = %d, want 201; body=%s", rec.Code, rec.Body)
	}
	if rec := send(t, s, "GET", "/api/rbac/v1/groups/", writer, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("write-only GET /groups/ = %d, want 403", rec.Code)
	}
}

// TestRBACGroupMembershipNeedsPrincipalWrite: changing who is in a group is
// the escalation path, so group:write alone is not enough (Django parity).
func TestRBACGroupMembershipNeedsPrincipalWrite(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	grantRBAC(t, db, "groupwriter", false, "rbac:group:write")
	grantRBAC(t, db, "accessadmin", false, "rbac:group:write", "rbac:principal:write")
	s := New(db)
	gw := mint(t, "100001", "groupwriter", false)
	aa := mint(t, "100001", "accessadmin", false)

	add := `{"principals":[{"username":"groupwriter"}]}`
	for _, m := range []string{"POST", "DELETE"} {
		path := "/api/rbac/v1/groups/g-a/principals/"
		body := add
		if m == "DELETE" {
			path += "?usernames=groupwriter"
			body = ""
		}
		if rec := send(t, s, m, path, gw, body); rec.Code != http.StatusForbidden {
			t.Errorf("group:write only %s principals = %d, want 403", m, rec.Code)
		}
		if rec := send(t, s, m, path, aa, body); rec.Code == http.StatusForbidden {
			t.Errorf("group:write+principal:write %s principals = 403, want allowed", m)
		}
	}
}

// TestRBACScopedGrantsFailClosed: rbac-mini cannot scope RBAC resources by
// resourceDefinitions, so a scoped grant must not become an unscoped one.
func TestRBACScopedGrantsFailClosed(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	grantRBAC(t, db, "scoped", true, "rbac:group:read", "rbac:group:write")
	s := New(db)
	header := mint(t, "100001", "scoped", false)
	if rec := send(t, s, "GET", "/api/rbac/v1/groups/", header, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped read = %d, want 403", rec.Code)
	}
	if rec := send(t, s, "POST", "/api/rbac/v1/groups/", header, `{"name":"x"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped write = %d, want 403", rec.Code)
	}
}

// TestRBACInactivePrincipalLosesRBACGrants: a stale JWT of a disabled user.
func TestRBACInactivePrincipalLosesRBACGrants(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	grantRBAC(t, db, "gone", false, "rbac:*:*")
	if _, err := db.Exec(`UPDATE principals SET is_active=0 WHERE username='gone'`); err != nil {
		t.Fatal(err)
	}
	s := New(db)
	header := mint(t, "100001", "gone", false)
	if rec := send(t, s, "GET", "/api/rbac/v1/groups/", header, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("inactive principal GET = %d, want 403", rec.Code)
	}
}

// TestRBACServiceAccountWithGrant: a service account is authorized the same
// way as a user, by its own grants.
func TestRBACServiceAccountWithGrant(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	grantRBAC(t, db, "service-account-svc-1", false, "rbac:group:read")
	s := New(db)
	header := mintServiceAccount(t, "100001", "svc-1")
	if rec := send(t, s, "GET", "/api/rbac/v1/groups/", header, ""); rec.Code != http.StatusOK {
		t.Fatalf("service account with group:read GET = %d, want 200; body=%s", rec.Code, rec.Body)
	}
	if rec := send(t, s, "POST", "/api/rbac/v1/groups/", header, `{"name":"x"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("service account without write = %d, want 403", rec.Code)
	}
}

// TestRBACOpenEndpointsAndSystemRoles: probes, /access/ (koku's hot path) and
// the system-role list stay available to any authenticated caller.
func TestRBACOpenEndpointsAndSystemRoles(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	s := New(db)
	user := mint(t, "100001", "test_user", false)
	for _, p := range []string{
		"/api/rbac/v1/access/?application=app",
		"/api/rbac/v1/status/",
		"/api/rbac/v1/ready/",
		"/api/rbac/v1/roles/?system=true",
	} {
		if rec := send(t, s, "GET", p, user, ""); rec.Code != http.StatusOK {
			t.Errorf("plain user GET %s = %d, want 200; body=%s", p, rec.Code, rec.Body)
		}
	}
	for _, p := range concat(readGroups, readRoles, readPrincipals, readPerms) {
		if rec := send(t, s, "GET", p, user, ""); rec.Code != http.StatusForbidden {
			t.Errorf("plain user GET %s = %d, want 403", p, rec.Code)
		}
	}
}

// TestRBACAuthzFailsClosedWhenStoreDown: an unreadable access list must
// never be treated as allowed.
func TestRBACAuthzFailsClosedWhenStoreDown(t *testing.T) {
	db := testdb.Open(t)
	s := New(db)
	header := mint(t, "100001", "someone", false)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rec := send(t, s, "GET", "/api/rbac/v1/groups/", header, "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed DB = %d, want 503 (never 200); body=%s", rec.Code, rec.Body)
	}
}

// TestRBACSystemParamOnlyOpensTheSystemRoleList: ?system=true is open to every
// caller on the role LIST only, where the handler really filters to system
// roles. The detail and /access/ routes ignore the parameter, so appending it
// there must not expose a custom role to a caller without rbac:role:read.
func TestRBACSystemParamOnlyOpensTheSystemRoleList(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	if _, err := db.Exec(`INSERT INTO roles(uuid, name, system, created, modified, tenant_id) VALUES('r-sys','sysRole',1,
		'2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatal(err)
	}
	s := New(db)
	user := mint(t, "100001", "test_user", false)

	rec := send(t, s, "GET", "/api/rbac/v1/roles/?system=true", user, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("system role list = %d, want 200; body=%s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "sysRole") || strings.Contains(rec.Body.String(), "roleA") {
		t.Fatalf("system=true list must hold system roles only; body=%s", rec.Body)
	}
	for _, p := range []string{
		"/api/rbac/v1/roles/r-a/?system=true",
		"/api/rbac/v1/roles/r-a/access/?system=true",
		"/api/rbac/v1/roles/?system=TRUE",
		"/api/rbac/v1/roles/?system=false",
	} {
		if rec := send(t, s, "GET", p, user, ""); rec.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403; body=%s", p, rec.Code, rec.Body)
		}
	}
}
