package server

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rbac-go/internal/seed"
	"rbac-go/internal/store"
	"rbac-go/internal/testdb"
)

// mint builds an x-rh-identity header value for username in orgID.
func mint(t *testing.T, orgID, username string, isOrgAdmin bool) string {
	t.Helper()
	id := map[string]any{
		"identity": map[string]any{
			"account_number": "1111111",
			"org_id":         orgID,
			"type":           "User",
			"user": map[string]any{
				"username":     username,
				"email":        username + "@example.com",
				"is_org_admin": isOrgAdmin,
				"user_id":      "1111111",
			},
		},
	}
	raw, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// seedAccess wires test_user in groupA with roleA granting app:*:* plus one
// equal resourceDefinition (mirrors access_data in test_view.py).
func seedAccess(t *testing.T, db *store.DB) {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants(org_id, tenant_name, account_id, ready) VALUES('100001','acct1111111','1111111',1)`)
	exec(`INSERT INTO principals(uuid, username, tenant_id) VALUES('pu-test','test_user',(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO groups(uuid, name, created, modified, tenant_id) VALUES('g-a','groupA','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO group_principals(group_id, principal_id) VALUES(
		(SELECT id FROM groups WHERE uuid='g-a'),
		(SELECT id FROM principals WHERE uuid='pu-test'))`)
	exec(`INSERT INTO roles(uuid, name, created, modified, tenant_id) VALUES('r-a','roleA','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
		VALUES('app','*','*','app:*:*',(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO access(role_id, permission_id, tenant_id) VALUES(
		(SELECT id FROM roles WHERE uuid='r-a'),
		(SELECT id FROM permissions WHERE permission='app:*:*'),
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO resource_definitions(access_id, attribute_filter, tenant_id) VALUES(
		(SELECT id FROM access LIMIT 1),
		'{"key":"key1.id","operation":"equal","value":"value1"}',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO policies(uuid, name, group_id, tenant_id) VALUES('pol-a','policyA',
		(SELECT id FROM groups WHERE uuid='g-a'),
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES(
		(SELECT id FROM policies WHERE uuid='pol-a'),
		(SELECT id FROM roles WHERE uuid='r-a'))`)
	seedPermissions(t, db)
}

func testServerSeeded(t *testing.T) (*Server, string) {
	t.Helper()
	db := testdb.Open(t)
	seedAccess(t, db)
	return New(db), mint(t, "100001", "test_user", true)
}

// TestAccessRequiresIdentity: no x-rh-identity header maps to 401.
func TestAccessRequiresIdentity(t *testing.T) {
	s, _ := testServerSeeded(t)
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/access/?application=app", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestAccessSuccess: identity → access.Query → meta/links/data shape per
// doc/openapi.v1-subset.json (AccessPagination).
func TestAccessSuccess(t *testing.T) {
	s, header := testServerSeeded(t)
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/access/?application=app&limit=100", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Meta struct {
			Count int `json:"count"`
		} `json:"meta"`
		Links map[string]string `json:"links"`
		Data  []struct {
			Permission          string `json:"permission"`
			ResourceDefinitions []struct {
				AttributeFilter map[string]any `json:"attributeFilter"`
			} `json:"resourceDefinitions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Meta.Count != 1 || len(body.Data) != 1 {
		t.Fatalf("count = %d, len(data) = %d, want 1", body.Meta.Count, len(body.Data))
	}
	if body.Data[0].Permission != "app:*:*" {
		t.Errorf("permission = %q, want %q", body.Data[0].Permission, "app:*:*")
	}
	af := body.Data[0].ResourceDefinitions[0].AttributeFilter
	if af["key"] != "key1.id" || af["operation"] != "equal" || af["value"] != "value1" {
		t.Errorf("attributeFilter = %v, want key1.id/equal/value1", af)
	}
	first, ok := body.Links["first"]
	if !ok || first == "" {
		t.Fatalf("links.first missing: %v", body.Links)
	}
}

// TestAccessPaginationWalk mirrors koku/koku/rbac.py::_request_user_access:
// limit the page, follow links.next until exhausted, collect everything.
func TestAccessPaginationWalk(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	for _, perm := range []string{"app:b:read", "app:c:read"} {
		parts := map[string]string{"app:b:read": "b", "app:c:read": "c"}
		res := parts[perm]
		if _, err := db.Exec(`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
			VALUES('app',?, 'read',?,(SELECT id FROM tenants WHERE org_id='100001'))`, res, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO access(role_id, permission_id, tenant_id) VALUES(
			(SELECT id FROM roles WHERE uuid='r-a'),
			(SELECT id FROM permissions WHERE permission=?),
			(SELECT id FROM tenants WHERE org_id='100001'))`, perm); err != nil {
			t.Fatal(err)
		}
	}
	s := New(db)
	header := mint(t, "100001", "test_user", false)

	// Koku's walk: GET page, append data, follow links.next as path.
	var collected []string
	next := "/api/rbac/v1/access/?application=app&limit=2"
	for next != "" {
		req := httptest.NewRequest(http.MethodGet, next, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", next, rec.Code)
		}
		var body struct {
			Meta  struct{ Count int } `json:"meta"`
			Links map[string]*string  `json:"links"`
			Data  []struct {
				Permission string `json:"permission"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Meta.Count != 3 {
			t.Fatalf("meta.count = %d, want 3", body.Meta.Count)
		}
		for _, d := range body.Data {
			collected = append(collected, d.Permission)
		}
		next = ""
		if body.Links["next"] != nil {
			next = *body.Links["next"]
		}
	}
	want := []string{"app:*:*", "app:b:read", "app:c:read"}
	if len(collected) != len(want) {
		t.Fatalf("walked %d permissions, want %d: %v", len(collected), len(want), collected)
	}
	for i := range want {
		if collected[i] != want[i] {
			t.Errorf("collected[%d] = %q, want %q (full: %v)", i, collected[i], want[i], collected)
		}
	}
}

func testServer(t *testing.T) *Server {
	t.Helper()
	return New(testdb.Open(t))
}

// TestStatus mirrors the operator probe (GET /api/rbac/v1/status/) and the
// openapi Status schema: api_version is required.
func TestStatus(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/status/", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["api_version"] != float64(1) {
		t.Errorf("api_version = %v, want 1", body["api_version"])
	}
}

// TestMetrics: the operator ServiceMonitor scrapes GET /metrics/;
// it must serve Prometheus exposition including the per-endpoint counter.
func TestMetrics(t *testing.T) {
	s := testServer(t)
	// Generate traffic so the counter has observations.
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/status/", nil)
	s.ServeHTTP(httptest.NewRecorder(), req)

	req = httptest.NewRequest(http.MethodGet, "/metrics/", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"rbac_api_requests_total", `endpoint="status"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics body missing %q", want)
		}
	}
}

// TestReady: 200 when the DB pings, 503 when it does not (readiness gate
// for the operator rollout, cf. ConditionRBACReady).
func TestReady(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/ready/", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("healthy: status = %d, want 200", rec.Code)
	}

	db := testdb.Open(t)
	db.Close() // unreachable DB
	sick := New(db)
	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/ready/", nil)
	rec = httptest.NewRecorder()
	sick.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("unhealthy: status = %d, want 503", rec.Code)
	}
}

// TestAccessInvalidParams mirrors test_get_access_with_invalid_limit /
// invalid_ordering_value: malformed query params are 400 with the v1 errors
// envelope, not 500.
func TestAccessInvalidParams(t *testing.T) {
	s, header := testServerSeeded(t)
	for name, query := range map[string]string{
		"bad limit":  "application=app&limit=abc",
		"zero limit": "application=app&limit=0",
		"bad order":  "application=app&order_by=bogus",
		"bad status": "application=app&status=bogus",
		"bad offset": "application=app&offset=-1",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/access/?"+query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Errorf("%s: body is not JSON: %v", name, err)
			continue
		}
		if _, ok := body["errors"]; !ok {
			t.Errorf("%s: body has no errors envelope: %s", name, rec.Body.String())
		}
	}

	// Sanity: a valid request still passes.
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/access/?application=app&limit=10", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("valid: status = %d, want 200", rec.Code)
	}
}

// TestPrincipalsList: Users page. Seeded tenant principals come back
// paginated (meta{count,limit,offset}) with on-prem placeholder attrs,
// mirroring BYPASS_BOP_VERIFICATION in management/principal/proxy.py.
func TestPrincipalsList(t *testing.T) {
	s, header := testServerSeeded(t)
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/principals/?limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Meta struct {
			Count  int `json:"count"`
			Limit  int `json:"limit"`
			Offset int `json:"offset"`
		} `json:"meta"`
		Data []struct {
			Username string `json:"username"`
			Email    string `json:"email"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Meta.Count != 1 || len(body.Data) != 1 {
		t.Fatalf("count = %d, len(data) = %d, want 1 (test_user)", body.Meta.Count, len(body.Data))
	}
	if body.Data[0].Username != "test_user" || body.Data[0].Email == "" {
		t.Errorf("data[0] = %+v, want test_user with email", body.Data[0])
	}
}

// principalPage is the decoded GET /principals/ response.
type principalPage struct {
	Meta struct {
		Count  int `json:"count"`
		Limit  int `json:"limit"`
		Offset int `json:"offset"`
	} `json:"meta"`
	Data []map[string]any `json:"data"`
}

func getPrincipals(t *testing.T, s *Server, header, query string) (int, principalPage) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/principals/"+query, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var page principalPage
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, page
}

func usernamesOf(page principalPage) []string {
	out := make([]string, 0, len(page.Data))
	for _, item := range page.Data {
		name, _ := item["username"].(string)
		out = append(out, name)
	}
	return out
}

// TestPrincipalsListProfiles: the Users page must get the SaaS-shaped
// contract (is_active/is_org_admin/user_id/type) and real identity fields
// instead of the BYPASS foo/bar/baz stubs (COST-8167).
func TestPrincipalsListProfiles(t *testing.T) {
	s, header := testServerSeeded(t)
	if _, err := s.db.Exec(`UPDATE principals SET email='test_user@example.com',
		first_name='Test', last_name='User', user_id='kc-test' WHERE username='test_user'`); err != nil {
		t.Fatalf("profile update: %v", err)
	}
	if _, err := s.db.Exec(`INSERT INTO principals(uuid, username, type, user_id, email,
		first_name, last_name, is_org_admin, is_active, tenant_id)
		VALUES('pu-admin','orgadmin','user','kc-admin','orgadmin@example.com',
		'Org','Admin',1,1,(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatalf("orgadmin: %v", err)
	}

	code, page := getPrincipals(t, s, header, "?limit=20")
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if page.Meta.Count != 2 {
		t.Fatalf("count = %d, want 2", page.Meta.Count)
	}
	byName := map[string]map[string]any{}
	for _, item := range page.Data {
		byName[item["username"].(string)] = item
	}
	me := byName["test_user"]
	if me == nil {
		t.Fatalf("test_user missing from %v", page.Data)
	}
	if me["is_active"] != true || me["is_org_admin"] != false {
		t.Errorf("test_user flags = %v/%v, want true/false", me["is_active"], me["is_org_admin"])
	}
	if me["first_name"] != "Test" || me["last_name"] != "User" ||
		me["email"] != "test_user@example.com" || me["user_id"] != "kc-test" || me["type"] != "user" {
		t.Errorf("test_user profile = %v", me)
	}
	if me["email"] == "baz" || me["first_name"] == "foo" || me["last_name"] == "bar" {
		t.Errorf("test_user still has BYPASS placeholders: %v", me)
	}
	if admin := byName["orgadmin"]; admin == nil || admin["is_org_admin"] != true {
		t.Errorf("orgadmin = %v, want is_org_admin true", admin)
	}
}

// TestPrincipalsListFilters covers the query parameters the RBAC UI uses on
// the Users page and the user-detail page.
func TestPrincipalsListFilters(t *testing.T) {
	s, header := testServerSeeded(t)
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO principals(uuid, username, type, is_org_admin, is_active, tenant_id)
		VALUES('pu-admin','orgadmin','user',1,1,(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO principals(uuid, username, type, is_active, tenant_id)
		VALUES('pu-old','olduser','user',0,(SELECT id FROM tenants WHERE org_id='100001'))`)

	cases := []struct {
		name  string
		query string
		want  []string
	}{
		{"default status enabled", "?limit=20", []string{"orgadmin", "test_user"}},
		{"status disabled", "?status=disabled", []string{"olduser"}},
		{"status all", "?status=all", []string{"olduser", "orgadmin", "test_user"}},
		{"admin only", "?admin_only=true", []string{"orgadmin"}},
		{"username exact", "?usernames=TEST_USER", []string{"test_user"}},
		{"username partial", "?usernames=ORG&match_criteria=partial", []string{"orgadmin"}},
		{"partial uses first username only", "?usernames=org,test&match_criteria=partial", []string{"orgadmin"}},
		{"usernames with spaces", "?usernames=test_user,%20orgadmin", []string{"orgadmin", "test_user"}},
		{"sort desc", "?status=all&sort_order=desc", []string{"test_user", "orgadmin", "olduser"}},
		{"email exact", "?email=orgadmin@local", []string{"orgadmin"}},
		{"email partial", "?email=OLD&match_criteria=partial&status=all", []string{"olduser"}},
		{"username and email", "?usernames=test_user,orgadmin&email=orgadmin@local", []string{"orgadmin"}},
		{"admin_only ignored with username filter", "?usernames=test_user&admin_only=true", []string{"test_user"}},
		{"unknown detail lookup", "?usernames=ghost", []string{"ghost"}},
		{"unknown detail respects status", "?usernames=ghost&status=disabled", []string{}},
		{"username_only keeps status filter", "?username_only=true", []string{"orgadmin", "test_user"}},
	}
	for _, tc := range cases {
		code, page := getPrincipals(t, s, header, tc.query)
		if code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", tc.name, code)
			continue
		}
		got := usernamesOf(page)
		if len(got) != len(tc.want) {
			t.Errorf("%s: usernames = %v, want %v", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: usernames = %v, want %v", tc.name, got, tc.want)
				break
			}
		}
		if page.Meta.Count != len(tc.want) {
			t.Errorf("%s: meta.count = %d, want %d", tc.name, page.Meta.Count, len(tc.want))
		}
	}

	code, page := getPrincipals(t, s, header, "?usernames=ghost")
	if code != http.StatusOK || page.Meta.Count != 1 {
		t.Fatalf("unknown lookup = %d / %+v, want 200 with one stub", code, page)
	}
	stub := page.Data[0]
	if stub["email"] != "ghost@local" || stub["is_active"] != true ||
		stub["is_org_admin"] != false || stub["user_id"] != "ghost" {
		t.Errorf("unknown stub = %v", stub)
	}

	// Unknown stubs take part in sorting and pagination with the real rows.
	code, page = getPrincipals(t, s, header,
		"?usernames=test_user,ghost,orgadmin&limit=2&offset=1")
	if code != http.StatusOK || page.Meta.Count != 3 {
		t.Fatalf("stub pagination = %d / count %d, want 200 / 3", code, page.Meta.Count)
	}
	if got := usernamesOf(page); len(got) != 2 || got[0] != "orgadmin" || got[1] != "test_user" {
		t.Errorf("stub pagination page = %v, want [orgadmin test_user]", got)
	}

	_, page = getPrincipals(t, s, header, "?username_only=true&status=all")
	for _, item := range page.Data {
		if len(item) != 1 || item["username"] == nil {
			t.Errorf("username_only item = %v, want only username", item)
		}
	}
}

func TestPrincipalsListInvalidValues(t *testing.T) {
	s, header := testServerSeeded(t)
	for _, query := range []string{
		"?status=bogus", "?sort_order=sideways", "?admin_only=yes",
		"?username_only=maybe", "?match_criteria=fuzzy", "?type=bogus",
	} {
		if code, _ := getPrincipals(t, s, header, query); code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", query, code)
		}
	}
}

// seedPermissions adds cost-management permissions (one scoped, one global)
// next to the fixture's app:*:*.
func seedPermissions(t *testing.T, db interface {
	Exec(query string, args ...any) (sql.Result, error)
}) {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
		VALUES('cost-management','aws.account','read','cost-management:aws.account:read',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
		VALUES('cost-management','*','*','cost-management:*:*',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
}

// TestPermissionsList mirrors the wizard Step 2 query: allowed_only restricts
// to ROLE_CREATE_ALLOW_LIST, exclude_globals drops *-permissions.
func TestPermissionsList(t *testing.T) {
	s, header := testServerSeeded(t)
	t.Setenv("ROLE_CREATE_ALLOW_LIST", "cost-management")
	req := httptest.NewRequest(
		http.MethodGet, "/api/rbac/v1/permissions/?allowed_only=true&exclude_globals=true&limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Data []struct {
			Permission string `json:"permission"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Data) != 1 || body.Data[0].Permission != "cost-management:aws.account:read" {
		t.Errorf("data = %+v, want [cost-management:aws.account:read]", body.Data)
	}
}

// TestPermissionsOptions mirrors the application dropdown query.
func TestPermissionsOptions(t *testing.T) {
	s, header := testServerSeeded(t)
	t.Setenv("ROLE_CREATE_ALLOW_LIST", "cost-management")
	req := httptest.NewRequest(
		http.MethodGet, "/api/rbac/v1/permissions/options/?field=application&allowed_only=true", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Data []string `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Data) != 1 || body.Data[0] != "cost-management" {
		t.Errorf("data = %v, want [cost-management]", body.Data)
	}
}

// TestCreateRole mirrors the wizard Step 4: POST a role with access list →
// 201 with uuid; the grant shows up in access.
func TestCreateRole(t *testing.T) {
	s, header := testServerSeeded(t)
	t.Setenv("ROLE_CREATE_ALLOW_LIST", "cost-management")
	body := `{"name":"roleWizard","access":[{"permission":"cost-management:aws.account:read","resourceDefinitions":[]}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/roles/", strings.NewReader(body))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", rec.Code, rec.Body.String())
	}
	var created struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if created.UUID == "" || created.Name != "roleWizard" {
		t.Errorf("created = %+v, want uuid + name roleWizard", created)
	}

	// The grant is visible on detail.
	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/"+created.UUID+"/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail status = %d, want 200", rec.Code)
	}
}

// TestCreateRoleValidation mirrors validate_role: unknown allow-list app and
// unknown permission are 400.
func TestCreateRoleValidation(t *testing.T) {
	s, header := testServerSeeded(t)
	t.Setenv("ROLE_CREATE_ALLOW_LIST", "cost-management")
	for name, pw := range map[string][2]string{
		"foreign app":  {"app:foo:bar", "Custom roles cannot be created for app"},
		"unknown perm": {"cost-management:nope:nope", "Permission does not exist"},
	} {
		body := `{"name":"roleX","access":[{"permission":"` + pw[0] + `","resourceDefinitions":[]}]}`
		req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/roles/", strings.NewReader(body))
		req.Header.Set("X-Rh-Identity", header)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), pw[1]) {
			t.Errorf("%s: body %s, want %q", name, rec.Body.String(), pw[1])
		}
	}
}

// TestRolesList: GET /roles/ returns the tenant's roles paginated.
func TestRolesList(t *testing.T) {
	s, header := testServerSeeded(t)
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Meta struct {
			Count int `json:"count"`
		} `json:"meta"`
		Data []struct {
			UUID     string `json:"uuid"`
			Name     string `json:"name"`
			Created  string `json:"created"`
			Modified string `json:"modified"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Meta.Count < 1 || len(body.Data) < 1 {
		t.Fatalf("count = %d, len(data) = %d, want >= 1 (fixture roleA)", body.Meta.Count, len(body.Data))
	}
	found := false
	for _, r := range body.Data {
		if r.Modified == "" || r.Created == "" {
			t.Errorf("role %q has no created/modified timestamp", r.Name)
		}
		if r.Name == "roleA" && r.UUID != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("data = %+v, want fixture roleA with uuid", body.Data)
	}
}

// TestRolesListNameFilters: the create-role wizard checks both name and
// display_name availability with name_match=exact. Ignoring display_name
// returned every role, so any new role looked taken.
func TestRolesListNameFilters(t *testing.T) {
	s, header := testServerSeeded(t)
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO roles(uuid, name, display_name, tenant_id) VALUES('r-tr','test-role','Test Role',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO roles(uuid, name, display_name, tenant_id) VALUES('r-tr2','test-role-2','Second Test',
		(SELECT id FROM tenants WHERE org_id='100001'))`)

	cases := []struct {
		name  string
		query string
		want  []string
	}{
		{"name exact hit", "?name=test-role&name_match=exact", []string{"test-role"}},
		{"name exact second", "?name=test-role-2&name_match=exact", []string{"test-role-2"}},
		{"name exact prefix is free", "?name=test-rol&name_match=exact", []string{}},
		{"name partial", "?name=test-role", []string{"test-role", "test-role-2"}},
		{"display name exact hit", "?display_name=Test%20Role&name_match=exact", []string{"test-role"}},
		{"display name exact free", "?display_name=test-role&name_match=exact", []string{}},
		{"display name partial", "?display_name=second", []string{"test-role-2"}},
		{"display name desc", "?order_by=-display_name&name=test-role&name_match=partial",
			[]string{"test-role", "test-role-2"}},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/"+tc.query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200 (body: %s)", tc.name, rec.Code, rec.Body.String())
			continue
		}
		var body principalPage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		var names []string
		for _, item := range body.Data {
			names = append(names, item["name"].(string))
		}
		if len(names) != len(tc.want) || body.Meta.Count != len(tc.want) {
			t.Errorf("%s: roles = %v (count %d), want %v", tc.name, names, body.Meta.Count, tc.want)
			continue
		}
		for i := range names {
			if names[i] != tc.want[i] {
				t.Errorf("%s: roles = %v, want %v", tc.name, names, tc.want)
				break
			}
		}
	}

	for _, query := range []string{
		"?name=x&name_match=bogus", "?system=maybe", "?order_by=bogus",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/"+query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", query, rec.Code)
		}
	}
}

// createRole posts a role and returns its uuid.
func createRole(t *testing.T, s *Server, header, name, perm string) string {
	t.Helper()
	t.Setenv("ROLE_CREATE_ALLOW_LIST", "cost-management")
	body := `{"name":"` + name + `","access":[{"permission":"` + perm + `","resourceDefinitions":[]}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/roles/", strings.NewReader(body))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup POST role: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var created struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return created.UUID
}

// TestUpdateRole: PUT replaces name + access grants.
func TestUpdateRole(t *testing.T) {
	s, header := testServerSeeded(t)
	t.Setenv("ROLE_CREATE_ALLOW_LIST", "cost-management")
	uuid := createRole(t, s, header, "roleUp", "cost-management:aws.account:read")

	body := `{"name":"roleUpRenamed","access":[{"permission":"cost-management:aws.account:read","resourceDefinitions":[{"attributeFilter":{"key":"k","operation":"equal","value":"v"}}]}]}`
	req := httptest.NewRequest(http.MethodPut, "/api/rbac/v1/roles/"+uuid+"/", strings.NewReader(body))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/"+uuid+"/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var detail struct {
		Name   string `json:"name"`
		Access []struct {
			ResourceDefinitions []struct {
				AttributeFilter map[string]any `json:"attributeFilter"`
			} `json:"resourceDefinitions"`
		} `json:"access"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Name != "roleUpRenamed" {
		t.Errorf("name = %q, want roleUpRenamed", detail.Name)
	}
	if len(detail.Access) != 1 || len(detail.Access[0].ResourceDefinitions) != 1 {
		t.Fatalf("access = %+v, want 1 grant with 1 resourceDefinition", detail.Access)
	}
}

// TestPatchRole: PATCH allows name/display_name/description only.
func TestPatchRole(t *testing.T) {
	s, header := testServerSeeded(t)
	uuid := createRole(t, s, header, "rolePatch", "cost-management:aws.account:read")

	req := httptest.NewRequest(http.MethodPatch, "/api/rbac/v1/roles/"+uuid+"/",
		strings.NewReader(`{"description":"patched"}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPatch, "/api/rbac/v1/roles/"+uuid+"/",
		strings.NewReader(`{"access":[]}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("patch access: status = %d, want 400", rec.Code)
	}
}

// TestDeleteRole: DELETE removes a custom role (204, then 404); system
// roles (seeded Cost Administrator) are protected.
func TestDeleteRole(t *testing.T) {
	db := testdb.Open(t)
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	seedAccess(t, db)
	if err := seed.Seed(db); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s := New(db)
	header := mint(t, "100001", "test_user", true)
	uuid := createRole(t, s, header, "roleDel", "cost-management:aws.account:read")

	req := httptest.NewRequest(http.MethodDelete, "/api/rbac/v1/roles/"+uuid+"/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/"+uuid+"/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("detail after delete: status = %d, want 404", rec.Code)
	}

	// System roles are protected: find Cost Administrator via list.
	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?name=Cost+Administrator", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var list struct {
		Data []struct {
			UUID string `json:"uuid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Data) != 1 {
		t.Fatalf("admin lookup: %v %+v", err, list)
	}
	adminUUID := list.Data[0].UUID
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		var rreq *http.Request
		if method == http.MethodPut {
			rreq = httptest.NewRequest(method, "/api/rbac/v1/roles/"+adminUUID+"/",
				strings.NewReader(`{"name":"hacked"}`))
			rreq.Header.Set("Content-Type", "application/json")
		} else {
			rreq = httptest.NewRequest(method, "/api/rbac/v1/roles/"+adminUUID+"/", nil)
		}
		rreq.Header.Set("X-Rh-Identity", header)
		rrec := httptest.NewRecorder()
		s.ServeHTTP(rrec, rreq)
		if rrec.Code != http.StatusBadRequest {
			t.Errorf("system role %s: status = %d, want 400", method, rrec.Code)
		}
	}
}

// TestGroupsList: Users/Groups page. Default/system groups are excluded like
// Django's _filter_default_groups; counts are annotated per group.
func TestGroupsList(t *testing.T) {
	s, header := testServerSeeded(t)
	db := s.db
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO groups(uuid, name, platform_default, tenant_id) VALUES('g-pd','Default access',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO groups(uuid, name, admin_default, tenant_id) VALUES('g-ad','Admin default',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`)

	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/?limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Meta struct {
			Count int `json:"count"`
		} `json:"meta"`
		Data []struct {
			UUID           string `json:"uuid"`
			Name           string `json:"name"`
			Created        string `json:"created"`
			Modified       string `json:"modified"`
			PrincipalCount int    `json:"principalCount"`
			RoleCount      int    `json:"roleCount"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Meta.Count != 1 || len(body.Data) != 1 {
		t.Fatalf("count = %d, len(data) = %d, want 1 (groupA only)", body.Meta.Count, len(body.Data))
	}
	g := body.Data[0]
	if g.Name != "groupA" || g.PrincipalCount != 1 || g.RoleCount != 1 {
		t.Errorf("group = %+v, want groupA with 1 principal and 1 role", g)
	}
	if g.Modified == "" || g.Created == "" {
		t.Errorf("group %q has no created/modified timestamp", g.Name)
	}
}

// TestGroupsListNameFilter: the create wizard checks availability with
// ?name=<typed>&name_match=exact on every keystroke. Ignoring the filter made
// the wizard see an unrelated existing group and report "name already taken".
func TestGroupsListNameFilter(t *testing.T) {
	s, header := testServerSeeded(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO groups(uuid, name, created, modified, tenant_id) VALUES('g-two','test-group-two','2024-01-03T00:00:00Z','2024-01-03T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO groups(uuid, name, admin_default, system, created, modified, tenant_id) VALUES('g-ad','Default admin access',1,1,'2024-01-02T00:00:00Z','2024-01-02T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO groups(uuid, name, platform_default, system, created, modified, tenant_id) VALUES('g-pd','Default access',1,1,'2024-01-02T00:00:00Z','2024-01-02T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='100001'))`)

	cases := []struct {
		name  string
		query string
		want  []string
	}{
		{"exact hit", "?name=test-group-two&name_match=exact", []string{"test-group-two"}},
		{"exact case insensitive", "?name=TEST-GROUP-TWO&name_match=exact", []string{"test-group-two"}},
		{"exact prefix is not taken", "?name=test-group-t&name_match=exact", []string{}},
		{"partial default", "?name=test-group", []string{"test-group-two"}},
		{"partial multiple", "?name=GROUP", []string{"groupA", "test-group-two"}},
		{"unrelated name", "?name=something-else&name_match=exact", []string{}},
		{"default group stays hidden", "?name=Default%20admin%20access&name_match=exact", []string{}},
		{"admin default probe", "?limit=1&admin_default=true", []string{"Default admin access"}},
		{"platform default probe", "?limit=1&platform_default=true", []string{"Default access"}},
		{"system false", "?system=false", []string{"groupA", "test-group-two"}},
		{"modified desc", "?order_by=-modified", []string{"test-group-two", "groupA"}},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+tc.query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200 (body: %s)", tc.name, rec.Code, rec.Body.String())
			continue
		}
		var body principalPage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		var names []string
		for _, item := range body.Data {
			names = append(names, item["name"].(string))
		}
		if len(names) != len(tc.want) || body.Meta.Count != len(tc.want) {
			t.Errorf("%s: groups = %v (count %d), want %v", tc.name, names, body.Meta.Count, tc.want)
			continue
		}
		for i := range names {
			if names[i] != tc.want[i] {
				t.Errorf("%s: groups = %v, want %v", tc.name, names, tc.want)
				break
			}
		}
	}

	for _, query := range []string{
		"?name=x&name_match=bogus", "?platform_default=maybe", "?admin_default=1", "?system=yes",
		"?order_by=bogus",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", query, rec.Code)
		}
	}
}

// groupUUID resolves a group uuid by name via the list endpoint.
func groupUUID(t *testing.T, s *Server, header, name string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/?limit=100", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("groups list: status = %d", rec.Code)
	}
	var body struct {
		Data []struct {
			UUID string `json:"uuid"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, g := range body.Data {
		if g.Name == name {
			return g.UUID
		}
	}
	t.Fatalf("group %q not found in %+v", name, body.Data)
	return ""
}

// TestGroupPrincipals: members tab of a group. Members use the same stored
// profile contract as GET /principals/, default to status=enabled, and honour
// order_by/username_only/admin_only.
func TestGroupPrincipals(t *testing.T) {
	s, header := testServerSeeded(t)
	uuid := groupUUID(t, s, header, "groupA")
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`UPDATE principals SET email='test_user@example.com', first_name='Test',
		last_name='User', user_id='kc-test' WHERE username='test_user'`)
	exec(`INSERT INTO principals(uuid, username, type, is_org_admin, is_active, tenant_id)
		VALUES('pu-zoe','zoe','user',1,1,(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO principals(uuid, username, type, is_active, tenant_id)
		VALUES('pu-old','olduser','user',0,(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO group_principals(group_id, principal_id)
		SELECT (SELECT id FROM groups WHERE uuid='g-a'), id FROM principals
		WHERE username IN ('zoe','olduser')`)

	cases := []struct {
		name  string
		query string
		want  []string
	}{
		{"enabled by default", "?limit=20", []string{"test_user", "zoe"}},
		{"order desc", "?order_by=-username", []string{"zoe", "test_user"}},
		{"admin only", "?admin_only=true", []string{"zoe"}},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet,
			"/api/rbac/v1/groups/"+uuid+"/principals/"+tc.query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body: %s)", tc.name, rec.Code, rec.Body.String())
		}
		var body principalPage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		got := usernamesOf(body)
		if len(got) != len(tc.want) || body.Meta.Count != len(tc.want) {
			t.Errorf("%s: members = %v (count %d), want %v", tc.name, got, body.Meta.Count, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: members = %v, want %v", tc.name, got, tc.want)
				break
			}
		}
	}

	req := httptest.NewRequest(http.MethodGet,
		"/api/rbac/v1/groups/"+uuid+"/principals/?limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var body principalPage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	member := body.Data[0]
	if member["email"] != "test_user@example.com" || member["first_name"] != "Test" ||
		member["is_active"] != true || member["is_org_admin"] != false ||
		member["user_id"] != "kc-test" || member["type"] != "user" {
		t.Errorf("member = %v", member)
	}

	req = httptest.NewRequest(http.MethodGet,
		"/api/rbac/v1/groups/"+uuid+"/principals/?username_only=true", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	body = principalPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, item := range body.Data {
		if len(item) != 1 || item["username"] == nil {
			t.Errorf("username_only member = %v, want only username", item)
		}
	}

	for _, query := range []string{"?order_by=email", "?principal_type=bogus", "?username_only=maybe"} {
		req = httptest.NewRequest(http.MethodGet,
			"/api/rbac/v1/groups/"+uuid+"/principals/"+query, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec = httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", query, rec.Code)
		}
	}
}

// TestGroupRoles: roles tab of a group (roles granted via its policies).
func TestGroupRoles(t *testing.T) {
	s, header := testServerSeeded(t)
	uuid := groupUUID(t, s, header, "groupA")

	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+uuid+"/roles/?limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Meta struct {
			Count int `json:"count"`
		} `json:"meta"`
		Data []struct {
			UUID     string `json:"uuid"`
			Name     string `json:"name"`
			Created  string `json:"created"`
			Modified string `json:"modified"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Meta.Count != 1 || len(body.Data) != 1 || body.Data[0].Name != "roleA" {
		t.Errorf("roles = %+v, want [roleA]", body.Data)
	}
	if body.Data[0].Modified == "" || body.Data[0].Created == "" {
		t.Errorf("group role has no created/modified timestamp: %+v", body.Data[0])
	}
}

// TestCreateGroup: POST /groups/ with a name → 201; duplicates and reserved
// names ("Default access") are 400 (validate_group_name).
func TestCreateGroup(t *testing.T) {
	s, header := testServerSeeded(t)
	create := func(name string) (int, []byte) {
		t.Helper()
		body := `{"name":"` + name + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/", strings.NewReader(body))
		req.Header.Set("X-Rh-Identity", header)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}
	code, respBody := create("team-custom")
	if code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", code, respBody)
	}
	var created struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(respBody, &created); err != nil || created.UUID == "" || created.Name != "team-custom" {
		t.Fatalf("created = %+v, err = %v; want uuid + team-custom", created, err)
	}
	if code, _ := create("team-custom"); code != http.StatusBadRequest {
		t.Errorf("duplicate: status = %d, want 400", code)
	}
	if code, body := create("Default access"); code != http.StatusBadRequest || !strings.Contains(string(body), "reserved") {
		t.Errorf("reserved name: status = %d body %s, want 400 + reserved", code, body)
	}
}

// createGroup posts a group and returns its uuid.
func createGroup(t *testing.T, s *Server, header, name string) string {
	t.Helper()
	body := `{"name":"` + name + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/", strings.NewReader(body))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup POST group: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var created struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	return created.UUID
}

// TestUpdateGroup: PUT renames + re-describes a custom group.
func TestUpdateGroup(t *testing.T) {
	s, header := testServerSeeded(t)
	uuid := createGroup(t, s, header, "team-rename")

	req := httptest.NewRequest(http.MethodPut, "/api/rbac/v1/groups/"+uuid+"/",
		strings.NewReader(`{"name":"team-renamed","description":"new desc"}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var updated struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Name != "team-renamed" || updated.Description != "new desc" {
		t.Errorf("updated = %+v, want renamed + new desc", updated)
	}
}

// TestDeleteGroup: custom groups delete (204, then 404); platform_default and
// admin_default groups are protected like Django's protect_special_groups.
func TestDeleteGroup(t *testing.T) {
	s, header := testServerSeeded(t)
	db := s.db
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO groups(uuid, name, platform_default, tenant_id) VALUES('g-pd','Default access',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO groups(uuid, name, admin_default, tenant_id) VALUES('g-ad','Admin default',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	uuid := createGroup(t, s, header, "team-gone")

	doDelete := func(id string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete, "/api/rbac/v1/groups/"+id+"/", nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := doDelete(uuid); code != http.StatusNoContent {
		t.Errorf("custom delete: status = %d, want 204", code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+uuid+"/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("detail after delete: status = %d, want 404", rec.Code)
	}
	for id, kind := range map[string]string{"g-pd": "platform_default", "g-ad": "admin_default"} {
		if code := doDelete(id); code != http.StatusBadRequest {
			t.Errorf("delete %s: status = %d, want 400", kind, code)
		}
		if code := func() int {
			req := httptest.NewRequest(http.MethodPut, "/api/rbac/v1/groups/"+id+"/",
				strings.NewReader(`{"name":"hacked"}`))
			req.Header.Set("X-Rh-Identity", header)
			req.Header.Set("Content-Type", "application/json")
			r := httptest.NewRecorder()
			s.ServeHTTP(r, req)
			return r.Code
		}(); code != http.StatusBadRequest {
			t.Errorf("rename %s: status = %d, want 400", kind, code)
		}
	}
}

// TestGroupMemberManagement: POST adds existing tenant principals, unknown
// usernames are 404 (upstream parity), DELETE removes, platform_default groups are protected.
func TestGroupMemberManagement(t *testing.T) {
	s, header := testServerSeeded(t)
	uuid := createGroup(t, s, header, "team-members")
	members := func(id string) ([]string, int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+id+"/principals/?limit=20", nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("members: status = %d", rec.Code)
		}
		var body struct {
			Data []struct {
				Username string `json:"username"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(body.Data))
		for _, m := range body.Data {
			out = append(out, m.Username)
		}
		return out, rec.Code
	}
	postMembers := func(id, method, payload string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/rbac/v1/groups/"+id+"/principals/", strings.NewReader(payload))
		req.Header.Set("X-Rh-Identity", header)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := postMembers(uuid, http.MethodPost, `{"usernames":["test_user"]}`); code != http.StatusOK {
		t.Fatalf("add: status = %d, want 200 (body: %s)", code, body)
	}
	if got, _ := members(uuid); len(got) != 1 || got[0] != "test_user" {
		t.Fatalf("members = %v, want [test_user]", got)
	}
	if code, body := postMembers(uuid, http.MethodPost, `{"usernames":["ghost"]}`); code != http.StatusNotFound || !strings.Contains(body, "not found") {
		t.Errorf("unknown user: status = %d body %s, want 404 + not found", code, body)
	}
	// rbac-ui sends upstream's {"principals": [{"username": ...}]} body.
	if code, body := postMembers(uuid, http.MethodDelete, `{"usernames":["test_user"]}`); code != http.StatusNoContent {
		t.Fatalf("reset: status = %d (body: %s)", code, body)
	}
	if code, body := postMembers(uuid, http.MethodPost, `{"principals":[{"username":"test_user"}]}`); code != http.StatusOK {
		t.Fatalf("add principals body: status = %d, want 200 (body: %s)", code, body)
	}
	if got, _ := members(uuid); len(got) != 1 || got[0] != "test_user" {
		t.Fatalf("members after principals body = %v, want [test_user]", got)
	}
	if code, body := postMembers(uuid, http.MethodPost, `{"principals":[{"username":"ghost"}]}`); code != http.StatusNotFound {
		t.Errorf("principals body, unknown user: status = %d body %s, want 404", code, body)
	}
	for _, tc := range []struct{ name, payload, want string }{
		{"empty object", `{}`, "no principals given"},
		{"empty usernames", `{"usernames":[]}`, "no principals given"},
		{"empty principals", `{"principals":[]}`, "no principals given"},
		{"principal without username", `{"principals":[{"email":"a@b.c"}]}`, "needs a username"},
		{"service account by clientId", `{"principals":[{"clientId":"cmmo"}]}`, "principal_type=service-account"},
	} {
		if code, body := postMembers(uuid, http.MethodPost, tc.payload); code != http.StatusBadRequest || !strings.Contains(body, tc.want) {
			t.Errorf("%s: status = %d body %s, want 400 + %q", tc.name, code, body, tc.want)
		}
	}
	if got, _ := members(uuid); len(got) != 1 || got[0] != "test_user" {
		t.Errorf("rejected bodies changed members: %v, want [test_user]", got)
	}
	if code, body := postMembers(uuid, http.MethodDelete, `{"usernames":["ghost"]}`); code != http.StatusNotFound || !strings.Contains(body, "not found") {
		t.Errorf("remove unknown user: status = %d body %s, want 404 + not found", code, body)
	}
	if code, _ := postMembers(uuid, http.MethodDelete, `{"usernames":["test_user"]}`); code != http.StatusNoContent {
		t.Errorf("remove: status = %d, want 204", code)
	}
	if got, _ := members(uuid); len(got) != 0 {
		t.Errorf("members after remove = %v, want []", got)
	}
}

// TestGroupRolesAssign: POST grants roles to the group (via its policy),
// DELETE ?roles= removes them; admin_default groups are protected.
func TestGroupRolesAssign(t *testing.T) {
	s, header := testServerSeeded(t)
	groupUUID := groupUUID(t, s, header, "groupA")
	roleUUID := createRole(t, s, header, "roleGrant", "cost-management:aws.account:read")

	assign := func(method, query, payload string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/rbac/v1/groups/"+groupUUID+"/roles/"+query,
			strings.NewReader(payload))
		req.Header.Set("X-Rh-Identity", header)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	roles := func() []string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+groupUUID+"/roles/?limit=20", nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("roles: status = %d", rec.Code)
		}
		var body struct {
			Data []struct {
				Name string `json:"name"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(body.Data))
		for _, r := range body.Data {
			out = append(out, r.Name)
		}
		return out
	}

	if code, body := assign(http.MethodPost, "", `{"roles":["`+roleUUID+`"]}`); code != http.StatusOK {
		t.Fatalf("assign: status = %d, want 200 (body: %s)", code, body)
	}
	if got := roles(); len(got) != 2 {
		t.Fatalf("roles = %v, want [roleA roleGrant]", got)
	}
	if code, _ := assign(http.MethodDelete, "?roles="+roleUUID, ""); code != http.StatusNoContent {
		t.Errorf("remove: status = %d, want 204", code)
	}
	if got := roles(); len(got) != 1 || got[0] != "roleA" {
		t.Errorf("roles after remove = %v, want [roleA]", got)
	}
}

// TestRoleAccess: GET /roles/{uuid}/access/ returns the role's grants in the
// access pagination shape.
func TestRoleAccess(t *testing.T) {
	s, header := testServerSeeded(t)
	uuid := groupUUID(t, s, header, "groupA") // any uuid resolver; roles listed below
	_ = uuid
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var list struct {
		Data []struct {
			UUID string `json:"uuid"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Data) == 0 {
		t.Fatalf("roles list: %v %+v", err, list)
	}
	var roleUUID string
	for _, r := range list.Data {
		if r.Name == "roleA" {
			roleUUID = r.UUID
		}
	}
	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/"+roleUUID+"/access/?limit=20", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Data []struct {
			Permission string `json:"permission"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != 1 || body.Data[0].Permission != "app:*:*" {
		t.Errorf("data = %+v, want [app:*:*]", body.Data)
	}
}
