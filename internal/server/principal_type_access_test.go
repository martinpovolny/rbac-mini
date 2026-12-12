package server

import (
	"net/http"
	"strings"
	"testing"

	"rbac-go/internal/seed"
	"rbac-go/internal/testdb"
)

// The caller's identity type selects the principal type. A User identity must
// not receive a service account's grants by using its username, and a
// ServiceAccount identity must not receive a user's grants.
func TestAccessMatchesPrincipalTypeToIdentityType(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	if err := seed.Seed(db); err != nil {
		t.Fatal(err)
	}
	const clientID = "cost-management-operator"
	const reporter = "service-account-" + clientID
	if err := seed.Bootstrap(db, "100001", "1111111", []string{reporter}); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	// A user principal whose name looks like a service account, in groupA
	// (app:*:*). Only a User identity may resolve it.
	exec(`INSERT INTO principals(uuid, username, type, tenant_id) VALUES('pu-imp','service-account-impostor','user',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO group_principals(group_id, principal_id) VALUES(
		(SELECT id FROM groups WHERE uuid='g-a'), (SELECT id FROM principals WHERE uuid='pu-imp'))`)

	s := New(db)
	access := func(header, query string) string {
		t.Helper()
		rec := send(t, s, http.MethodGet, "/api/rbac/v1/access/?"+query, header, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /access/?%s returned %d: %s", query, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	const sourcesGrant = `"permission":"sources:*:*"`
	const appGrant = `"permission":"app:*:*"`

	if body := access(mintServiceAccount(t, "100001", clientID), "application=sources"); !strings.Contains(body, sourcesGrant) {
		t.Fatalf("service-account identity lost its bootstrap grant: %s", body)
	}
	if body := access(mint(t, "100001", reporter, false), "application=sources"); strings.Contains(body, sourcesGrant) {
		t.Fatalf("user identity received the service account's grant: %s", body)
	}
	if body := access(mint(t, "100001", "service-account-impostor", false), "application=app"); !strings.Contains(body, appGrant) {
		t.Fatalf("user identity lost its group grant: %s", body)
	}
	if body := access(mintServiceAccount(t, "100001", "impostor"), "application=app"); strings.Contains(body, appGrant) {
		t.Fatalf("service-account identity received a user's grant: %s", body)
	}

	// An org admin reading another principal's access names it explicitly,
	// so the override resolves either type.
	admin := mint(t, "100001", "test_user", true)
	if body := access(admin, "application=sources&username="+reporter); !strings.Contains(body, sourcesGrant) {
		t.Fatalf("admin override for a service account missed its grant: %s", body)
	}
}
