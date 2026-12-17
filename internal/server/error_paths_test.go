package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestGroupRolesUnknownRoleIs404: POST/DELETE with a role UUID that does not
// exist maps through groupRolesWriteError → 404 (ErrUnknownRole), matching
// insights-rbac's Http404 in management/group/definer.py.
func TestGroupRolesUnknownRoleIs404(t *testing.T) {
	s, header := testServerSeeded(t)
	groupUUID := groupUUID(t, s, header, "groupA")
	ghost := "00000000-0000-4000-8000-000000000099"

	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/"+groupUUID+"/roles/",
		strings.NewReader(`{"roles":["`+ghost+`"]}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("assign unknown role: status = %d, want 404 (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not found") {
		t.Errorf("assign body = %s, want not found", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete,
		"/api/rbac/v1/groups/"+groupUUID+"/roles/?roles="+ghost, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("remove unknown role: status = %d, want 404 (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestGroupRolesAdminDefaultProtected: role assign/remove on admin_default
// groups is rejected with 400 "cannot be modified".
func TestGroupRolesAdminDefaultProtected(t *testing.T) {
	s, header := testServerSeeded(t)
	if _, err := s.db.Exec(`INSERT INTO groups(uuid, name, admin_default, tenant_id) VALUES('g-ad','Admin default',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatal(err)
	}
	roleUUID := createRole(t, s, header, "roleForAd", "cost-management:aws.account:read")

	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/g-ad/roles/",
		strings.NewReader(`{"roles":["`+roleUUID+`"]}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "cannot be modified") {
		t.Fatalf("assign admin_default: status = %d body %s, want 400 + cannot be modified",
			rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete,
		"/api/rbac/v1/groups/g-ad/roles/?roles="+roleUUID, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "cannot be modified") {
		t.Fatalf("remove admin_default: status = %d body %s, want 400 + cannot be modified",
			rec.Code, rec.Body.String())
	}
}

// TestGroupRolesPlatformDefaultProtected: role assign/remove on
// platform_default groups must be rejected like Django's protect_special_groups.
func TestGroupRolesPlatformDefaultProtected(t *testing.T) {
	s, header := testServerSeeded(t)
	if _, err := s.db.Exec(`INSERT INTO groups(uuid, name, platform_default, tenant_id) VALUES('g-pd','Default access',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatal(err)
	}
	roleUUID := createRole(t, s, header, "roleForPd", "cost-management:aws.account:read")

	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/g-pd/roles/",
		strings.NewReader(`{"roles":["`+roleUUID+`"]}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("assign platform_default: status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), "cannot be modified") &&
		!strings.Contains(rec.Body.String(), "platform_default") {
		t.Errorf("assign body = %s, want protect wording", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete,
		"/api/rbac/v1/groups/g-pd/roles/?roles="+roleUUID, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("remove platform_default: status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestGroupRolesMissingGroup: assign/remove/list against an unknown group UUID → 404.
func TestGroupRolesMissingGroup(t *testing.T) {
	s, header := testServerSeeded(t)
	missing := "00000000-0000-4000-8000-0000000000aa"
	roleUUID := createRole(t, s, header, "roleOrphan", "cost-management:aws.account:read")

	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/"+missing+"/roles/",
		strings.NewReader(`{"roles":["`+roleUUID+`"]}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("assign missing group: status = %d, want 404 (body: %s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete,
		"/api/rbac/v1/groups/"+missing+"/roles/?roles="+roleUUID, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("remove missing group: status = %d, want 404", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+missing+"/roles/?limit=10", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("list roles missing group: status = %d, want 404", rec.Code)
	}
}

// TestMissingGroupAndRoleDetail: GET detail for unknown UUIDs → 404.
func TestMissingGroupAndRoleDetail(t *testing.T) {
	s, header := testServerSeeded(t)
	missing := "00000000-0000-4000-8000-0000000000bb"
	for _, path := range []string{
		"/api/rbac/v1/groups/" + missing + "/",
		"/api/rbac/v1/roles/" + missing + "/",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404 (body: %s)", path, rec.Code, rec.Body.String())
		}
	}
}

// TestGroupRolesWriteErrorSkipsUnexpected500 documents that the unexpected
// 500 branch of groupRolesWriteError is not reachable without injecting a
// store/driver failure; no production change is allowed here to force it.
func TestGroupRolesWriteErrorSkipsUnexpected500(t *testing.T) {
	t.Skip("500/unexpected path in groupRolesWriteError requires a broken DB/driver; cannot trigger without production changes")
}

// TestSystemGroupWritesProtected: like upstream protect_special_groups, a
// system group (for example the reporting bootstrap group) cannot be renamed
// or deleted through the API, and it survives both attempts.
func TestSystemGroupWritesProtected(t *testing.T) {
	s, header := testServerSeeded(t)
	if _, err := s.db.Exec(`INSERT INTO groups(uuid, name, system, tenant_id) VALUES('g-sys','Reporting',1,
		(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPut, "/api/rbac/v1/groups/g-sys/",
		strings.NewReader(`{"name":"Renamed"}`))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "UPDATE cannot be performed on system groups") {
		t.Fatalf("update system group: status = %d body %s, want 400 + system wording", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/rbac/v1/groups/g-sys/", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "DELETE cannot be performed on system groups") {
		t.Fatalf("delete system group: status = %d body %s, want 400 + system wording", rec.Code, rec.Body.String())
	}

	var name string
	if err := s.db.QueryRow(`SELECT name FROM groups WHERE uuid='g-sys'`).Scan(&name); err != nil || name != "Reporting" {
		t.Fatalf("system group after writes: name=%q err=%v, want unchanged", name, err)
	}
}

// TestSystemGroupRolesReadOnly: the reporting bootstrap group (system, not a
// default group) grants its roles to every reporting client, so role
// changes through the API are refused and the roles stay as they were.
func TestSystemGroupRolesReadOnly(t *testing.T) {
	s, header := testServerSeeded(t)
	if _, err := s.db.Exec(`INSERT INTO groups(uuid, name, system, tenant_id) VALUES('g-sys','Reporting',0,
		(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO roles(uuid, name, tenant_id) VALUES('r-b','roleB',
		(SELECT id FROM tenants WHERE org_id='100001'))`); err != nil {
		t.Fatal(err)
	}
	sourcesAdmin, costAdmin := "r-a", "r-b"
	do := func(method, target, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body == "" {
			req = httptest.NewRequest(method, target, nil)
		} else {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(http.MethodPost, "/api/rbac/v1/groups/g-sys/roles/", `{"roles":["`+sourcesAdmin+`"]}`); rec.Code != http.StatusOK {
		t.Fatalf("seed role on regular group: status = %d body %s", rec.Code, rec.Body.String())
	}
	if _, err := s.db.Exec(`UPDATE groups SET system=1 WHERE uuid='g-sys'`); err != nil {
		t.Fatal(err)
	}

	rec := do(http.MethodPost, "/api/rbac/v1/groups/g-sys/roles/", `{"roles":["`+costAdmin+`"]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ADD ROLES cannot be performed on system groups") {
		t.Fatalf("add role to system group: status = %d body %s, want 400 + system wording", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodDelete, "/api/rbac/v1/groups/g-sys/roles/?roles="+sourcesAdmin, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "REMOVE ROLES cannot be performed on system groups") {
		t.Fatalf("remove role from system group: status = %d body %s, want 400 + system wording", rec.Code, rec.Body.String())
	}

	var names []string
	rows, err := s.db.Query(`SELECT r.name FROM roles r JOIN policy_roles pr ON pr.role_id = r.id
		JOIN policies p ON p.id = pr.policy_id JOIN groups g ON g.id = p.group_id
		WHERE g.uuid = 'g-sys' ORDER BY r.name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if strings.Join(names, ",") != "roleA" {
		t.Fatalf("system group roles after writes = %v, want [roleA]", names)
	}
}
