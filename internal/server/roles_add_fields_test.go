package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// COST-8762: GET /roles/ must carry policyCount and accessCount on every role
// and honour add_fields (groups_in_count, groups_in, access) like upstream
// insights-rbac (management/role/view.py LIST_ROLE_FIELDS, VALID_FIELD_VALUES).
// The on-prem Roles page renders its Groups and Permissions columns from
// groups_in_count and accessCount.

type listedRole struct {
	Name          string `json:"name"`
	PolicyCount   *int   `json:"policyCount"`
	AccessCount   *int   `json:"accessCount"`
	GroupsInCount *int   `json:"groups_in_count"`
	GroupsIn      *[]struct {
		Name        string  `json:"name"`
		UUID        string  `json:"uuid"`
		Description *string `json:"description"`
	} `json:"groups_in"`
	Access *[]struct {
		Permission string `json:"permission"`
	} `json:"access"`
}

// seedRoleListExtras adds roleB (custom, no group, no access) and, in the
// public tenant, a platform-default group and an admin-default group that
// both hold roleA.
func seedRoleListExtras(t *testing.T, s *Server) {
	t.Helper()
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	exec(`INSERT INTO roles(uuid, name, created, modified, tenant_id) VALUES('r-b','roleB','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='100001'))`)
	exec(`INSERT INTO tenants(org_id, tenant_name, ready)
		SELECT 'public-test', 'public', 1 WHERE NOT EXISTS (SELECT 1 FROM tenants WHERE tenant_name='public')`)
	for _, g := range []struct{ uuid, name, flags string }{
		{"g-platform", "Default access", "1, 0"},
		{"g-admin", "Default admin access", "0, 1"},
	} {
		exec(`INSERT INTO groups(uuid, name, platform_default, admin_default, tenant_id) VALUES('` + g.uuid + `','` + g.name + `',` + g.flags + `,
			(SELECT id FROM tenants WHERE tenant_name='public'))`)
		exec(`INSERT INTO policies(uuid, name, group_id, tenant_id) VALUES('pol-` + g.uuid + `','policy ` + g.name + `',
			(SELECT id FROM groups WHERE uuid='` + g.uuid + `'),
			(SELECT id FROM tenants WHERE tenant_name='public'))`)
		exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES(
			(SELECT id FROM policies WHERE uuid='pol-` + g.uuid + `'),
			(SELECT id FROM roles WHERE uuid='r-a'))`)
	}
}

func listRoles(t *testing.T, s *Server, header, query string) (int, map[string]listedRole, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?limit=100&system=false"+query, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, nil, rec.Body.String()
	}
	var body struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	roles := map[string]listedRole{}
	for _, raw := range body.Data {
		var r listedRole
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatalf("decode role: %v", err)
		}
		roles[r.Name] = r
	}
	return rec.Code, roles, rec.Body.String()
}

func intOf(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// TestRolesListCounts: policyCount and accessCount on every role without
// add_fields; the optional fields stay absent.
func TestRolesListCounts(t *testing.T) {
	s, header := testServerSeeded(t)
	seedRoleListExtras(t, s)
	code, roles, body := listRoles(t, s, header, "")
	if code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", code, body)
	}
	a, b := roles["roleA"], roles["roleB"]
	// roleA: groupA + platform default + admin default policies; one access row.
	if intOf(a.PolicyCount) != 3 || intOf(a.AccessCount) != 1 {
		t.Errorf("roleA policyCount=%d accessCount=%d, want 3 and 1", intOf(a.PolicyCount), intOf(a.AccessCount))
	}
	// Zero counts are reported, not omitted.
	if intOf(b.PolicyCount) != 0 || intOf(b.AccessCount) != 0 {
		t.Errorf("roleB policyCount=%d accessCount=%d, want 0 and 0", intOf(b.PolicyCount), intOf(b.AccessCount))
	}
	for _, field := range []string{`"groups_in"`, `"groups_in_count"`, `"access"`} {
		if strings.Contains(body, field) {
			t.Errorf("%s present without add_fields: %s", field, body)
		}
	}
}

// TestRolesListAddFields: the exact request the on-prem Roles page sends.
func TestRolesListAddFields(t *testing.T) {
	s, header := testServerSeeded(t) // org admin
	seedRoleListExtras(t, s)
	code, roles, body := listRoles(t, s, header,
		"&name_match=partial&scope=org_id&order_by=display_name&add_fields=groups_in_count%2Cgroups_in%2Caccess")
	if code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", code, body)
	}
	a := roles["roleA"]
	if intOf(a.GroupsInCount) != 3 || a.GroupsIn == nil || len(*a.GroupsIn) != 3 {
		t.Fatalf("roleA groups_in_count=%d groups_in=%v, want 3 groups (groupA, platform and admin default)",
			intOf(a.GroupsInCount), a.GroupsIn)
	}
	var names []string
	for _, g := range *a.GroupsIn {
		names = append(names, g.Name)
		if g.Name == "groupA" && (g.UUID != "g-a" || g.Description != nil) {
			t.Errorf("groupA entry = %+v, want uuid g-a and description null", g)
		}
	}
	if got := strings.Join(names, ","); got != "Default access,Default admin access,groupA" {
		t.Errorf("groups_in names = %s", got)
	}
	if a.Access == nil || len(*a.Access) != 1 || (*a.Access)[0].Permission != "app:*:*" {
		t.Errorf("roleA access = %v, want [app:*:*]", a.Access)
	}
	b := roles["roleB"]
	if intOf(b.GroupsInCount) != 0 || b.GroupsIn == nil || len(*b.GroupsIn) != 0 {
		t.Errorf("roleB groups_in_count=%d groups_in=%v, want 0 and []", intOf(b.GroupsInCount), b.GroupsIn)
	}
	if !strings.Contains(body, `"groups_in":[]`) {
		t.Errorf("empty groups_in must be [], not omitted: %s", body)
	}
}

// TestRolesListAddFieldsNonAdmin: admin-default groups are counted only for
// org admins (upstream obtain_groups_in).
func TestRolesListAddFieldsNonAdmin(t *testing.T) {
	s, _ := testServerSeeded(t)
	seedRoleListExtras(t, s)
	// A non-admin needs rbac:role:read to list roles at all.
	grantRBAC(t, s.db, "reader", false, "rbac:role:read")
	header := mint(t, "100001", "reader", false)
	code, roles, body := listRoles(t, s, header, "&add_fields=groups_in_count,groups_in")
	if code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", code, body)
	}
	a := roles["roleA"]
	if intOf(a.GroupsInCount) != 2 || a.GroupsIn == nil || len(*a.GroupsIn) != 2 {
		t.Fatalf("roleA groups_in_count=%d groups_in=%v, want groupA and the platform default", intOf(a.GroupsInCount), a.GroupsIn)
	}
	for _, g := range *a.GroupsIn {
		if g.Name == "Default admin access" {
			t.Errorf("admin-default group listed for a non-admin: %v", *a.GroupsIn)
		}
	}
	if a.Access != nil {
		t.Errorf("access present without add_fields=access: %s", body)
	}
}

// TestRolesListAddFieldsInvalid: unknown add_fields values are a 400 with
// upstream's message.
func TestRolesListAddFieldsInvalid(t *testing.T) {
	s, header := testServerSeeded(t)
	code, _, body := listRoles(t, s, header, "&add_fields=groups_in,bogus")
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", code, body)
	}
	if !strings.Contains(body, "add_fields query parameter value bogus is invalid") {
		t.Errorf("body = %s", body)
	}
}
