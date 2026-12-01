package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rbac-go/internal/testdb"
)

// mintServiceAccount builds an x-rh-identity header for a service account.
func mintServiceAccount(t *testing.T, orgID, clientID string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"identity": map[string]any{
			"org_id": orgID,
			"type":   "ServiceAccount",
			"service_account": map[string]any{
				"client_id": clientID,
				"username":  "service-account-" + clientID,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func send(t *testing.T, s http.Handler, method, path, header, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Rh-Identity", header)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

// writeRequests is every mutating endpoint of the v1 surface.
var writeRequests = []struct{ method, path, body string }{
	{"POST", "/api/rbac/v1/roles/", `{"name":"evil","access":[{"permission":"app:*:*"}]}`},
	{"PUT", "/api/rbac/v1/roles/r-a/", `{"name":"roleA2","access":[{"permission":"app:*:*"}]}`},
	{"PATCH", "/api/rbac/v1/roles/r-a/", `{"description":"x"}`},
	{"DELETE", "/api/rbac/v1/roles/r-a/", ""},
	{"POST", "/api/rbac/v1/groups/", `{"name":"evil"}`},
	{"PUT", "/api/rbac/v1/groups/g-a/", `{"name":"groupA2"}`},
	{"DELETE", "/api/rbac/v1/groups/g-a/", ""},
	{"POST", "/api/rbac/v1/groups/g-a/roles/", `{"roles":["r-a"]}`},
	{"DELETE", "/api/rbac/v1/groups/g-a/roles/?roles=r-a", ""},
	{"POST", "/api/rbac/v1/groups/g-a/principals/", `{"principals":[{"username":"peer_user"}]}`},
	{"DELETE", "/api/rbac/v1/groups/g-a/principals/?usernames=test_user", ""},
}

// TestWritesRequireOrgAdmin: a non-admin user or a service account must not
// be able to mutate RBAC data (privilege escalation: add self to an
// admin-roled group). Every mutating endpoint answers 403 and leaves the
// data untouched; the gateway only authenticates, it does not authorize.
func TestWritesRequireOrgAdmin(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	s := New(db)

	callers := map[string]string{
		"non-admin user":  mint(t, "100001", "test_user", false),
		"service account": mintServiceAccount(t, "100001", "svc-1"),
	}
	for who, header := range callers {
		for _, w := range writeRequests {
			t.Run(who+" "+w.method+" "+w.path, func(t *testing.T) {
				rec := send(t, s, w.method, w.path, header, w.body)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403; body=%s", rec.Code, rec.Body)
				}
				if !strings.Contains(rec.Body.String(), "You do not have permission to perform this action.") {
					t.Fatalf("403 body = %s, want v1 permission-denied detail", rec.Body)
				}
			})
		}
	}

	var roles, groups, members int
	for q, dst := range map[string]*int{
		`SELECT COUNT(*) FROM roles`:            &roles,
		`SELECT COUNT(*) FROM groups`:           &groups,
		`SELECT COUNT(*) FROM group_principals`: &members,
	} {
		if err := db.QueryRow(q).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	if roles != 1 || groups != 1 || members != 1 {
		t.Fatalf("data mutated by forbidden writes: roles=%d groups=%d members=%d, want 1/1/1", roles, groups, members)
	}
}

// TestOrgAdminCanStillWrite: the guard must not block admins.
func TestOrgAdminCanStillWrite(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	s := New(db)
	admin := mint(t, "100001", "test_user", true)

	rec := send(t, s, "POST", "/api/rbac/v1/groups/", admin, `{"name":"made-by-admin"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin POST /groups/ = %d, want 201; body=%s", rec.Code, rec.Body)
	}
}

// TestReadsStayOpenToNonAdmins: the on-prem UI and koku read as ordinary users.
func TestReadsStayOpenToNonAdmins(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	s := New(db)
	user := mint(t, "100001", "test_user", false)

	for _, p := range []string{
		"/api/rbac/v1/access/?application=app",
		"/api/rbac/v1/roles/",
		"/api/rbac/v1/groups/",
		"/api/rbac/v1/principals/",
		"/api/rbac/v1/permissions/",
	} {
		if rec := send(t, s, "GET", p, user, ""); rec.Code != http.StatusOK {
			t.Fatalf("non-admin GET %s = %d, want 200; body=%s", p, rec.Code, rec.Body)
		}
	}
}

// TestInvalidIdentityOnWriteIsUnauthorized: authentication failures stay 401;
// 403 is reserved for an authenticated, non-admin caller.
func TestInvalidIdentityOnWriteIsUnauthorized(t *testing.T) {
	db := testdb.Open(t)
	s := New(db)
	for _, header := range []string{"", "not-base64!!", base64.StdEncoding.EncodeToString([]byte(`{}`))} {
		rec := send(t, s, "POST", "/api/rbac/v1/groups/", header, `{"name":"x"}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("header %q: status = %d, want 401", header, rec.Code)
		}
	}
}
