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

// TestRolesListPolicyCountIsTenantScoped: another org assigning a shared
// public role to its own group must not change this org's policyCount, in
// the field or in order_by=policyCount (role list and group roles).
func TestRolesListPolicyCountIsTenantScoped(t *testing.T) {
	s, header := testServerSeeded(t)
	seedRoleListExtras(t, s)
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	public := `(SELECT id FROM tenants WHERE tenant_name='public')`
	exec(`INSERT INTO roles(uuid, name, created, modified, tenant_id) VALUES('r-shared','sharedRole','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',` + public + `)`)
	// This org: groupA holds the shared role (one policy).
	exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES((SELECT id FROM policies WHERE uuid='pol-a'),(SELECT id FROM roles WHERE uuid='r-shared'))`)
	// Another org: three groups hold it, so an unscoped count (4) would sort
	// sharedRole before roleA (3); the scoped count (1) keeps it after.
	exec(`INSERT INTO tenants(org_id, tenant_name, account_id, ready) VALUES('300003','acct3333333','3333333',1)`)
	other := `(SELECT id FROM tenants WHERE org_id='300003')`
	for _, n := range []string{"1", "2", "3"} {
		exec(`INSERT INTO groups(uuid, name, tenant_id) VALUES('g-other` + n + `','other` + n + `',` + other + `)`)
		exec(`INSERT INTO policies(uuid, name, group_id, tenant_id) VALUES('pol-other` + n + `','pol-other` + n + `',(SELECT id FROM groups WHERE uuid='g-other` + n + `'),` + other + `)`)
		exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES((SELECT id FROM policies WHERE uuid='pol-other` + n + `'),(SELECT id FROM roles WHERE uuid='r-shared'))`)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?limit=100&name=sharedRole", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var body struct {
		Data []listedRole `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Data) != 1 {
		t.Fatalf("decode: %v, %d roles (body: %s)", err, len(body.Data), rec.Body.String())
	}
	if got := intOf(body.Data[0].PolicyCount); got != 1 {
		t.Errorf("sharedRole policyCount = %d, want 1 (this org's policy only)", got)
	}

	// order_by=policyCount: roleA (3 policies) before sharedRole (1) before roleB (0).
	code, roles, raw := listRoles(t, s, header, "&order_by=-policyCount&name=role")
	if code != http.StatusOK {
		t.Fatalf("order_by=-policyCount: %d %s", code, raw)
	}
	if intOf(roles["sharedRole"].PolicyCount) != 1 || intOf(roles["roleA"].PolicyCount) != 3 {
		t.Errorf("policyCount roleA=%d sharedRole=%d, want 3 and 1", intOf(roles["roleA"].PolicyCount), intOf(roles["sharedRole"].PolicyCount))
	}
	if i, j, k := strings.Index(raw, `"roleA"`), strings.Index(raw, `"sharedRole"`), strings.Index(raw, `"roleB"`); !(i < j && j < k) {
		t.Errorf("order_by=-policyCount order wrong: %s", raw)
	}
	gcode, page, graw := getGroupRoles(t, s, header, "g-a", "order_by=-policyCount")
	if gcode != http.StatusOK || strings.Join(pageNames(page), ",") != "roleA,sharedRole" {
		t.Errorf("group roles order_by=-policyCount = %d %v, want roleA,sharedRole (body: %s)", gcode, pageNames(page), graw)
	}
}

// TestRolesListAddFieldsEmptyEntry: an empty entry in a non-empty add_fields
// list is invalid (upstream splits on commas), not silently skipped.
func TestRolesListAddFieldsEmptyEntry(t *testing.T) {
	s, header := testServerSeeded(t)
	for _, q := range []string{"&add_fields=groups_in,,access", "&add_fields=access,"} {
		code, _, body := listRoles(t, s, header, q)
		if code != http.StatusBadRequest || !strings.Contains(body, "add_fields query parameter value  is invalid") {
			t.Errorf("%s: status %d body %s, want 400 for the empty entry", q, code, body)
		}
	}
}

// TestRolesListOrderByBareMinus: "-" names no field.
func TestRolesListOrderByBareMinus(t *testing.T) {
	s, header := testServerSeeded(t)
	if code, _, body := listRoles(t, s, header, "&order_by=-"); code != http.StatusBadRequest {
		t.Errorf("order_by=-: status %d, want 400 (body: %s)", code, body)
	}
}

// TestRolesListSystemOpenPathHidesGroups: the open GET /roles/?system=true
// must not name the org's groups to a caller without RBAC grants; a caller
// with rbac:role:read gets groups_in as upstream returns it.
func TestRolesListSystemOpenPathHidesGroups(t *testing.T) {
	s, _ := testServerSeeded(t)
	seedRoleListExtras(t, s)
	grantRBAC(t, s.db, "plain", false)
	grantRBAC(t, s.db, "reader", false, "rbac:role:read")
	plain, reader := mint(t, "100001", "plain", false), mint(t, "100001", "reader", false)
	cases := []struct {
		header, query string
		want          int
	}{
		{plain, "", http.StatusOK},
		{plain, "&add_fields=access", http.StatusOK},
		{plain, "&add_fields=groups_in", http.StatusForbidden},
		{plain, "&add_fields=access,groups_in_count", http.StatusForbidden},
		{reader, "&add_fields=groups_in,groups_in_count", http.StatusOK},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?system=true"+c.query, nil)
		req.Header.Set("X-Rh-Identity", c.header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("system=true%s: status %d, want %d (body: %s)", c.query, rec.Code, c.want, rec.Body.String())
		}
	}
}

// TestRolesListOrderTieBreak: roles with equal sort keys are ordered by uuid,
// so a page walk (rbac-ui orders by display_name) sees each role exactly once.
func TestRolesListOrderTieBreak(t *testing.T) {
	s, header := testServerSeeded(t)
	for _, uuid := range []string{"r-tie-3", "r-tie-1", "r-tie-2"} {
		if _, err := s.db.Exec(`INSERT INTO roles(uuid, name, display_name, modified, tenant_id) VALUES(?, ?, 'Same display name', '2024-01-01T00:00:00Z',
			(SELECT id FROM tenants WHERE org_id='100001'))`, uuid, "role-"+uuid); err != nil {
			t.Fatal(err)
		}
	}
	for _, order := range []string{"display_name", "-display_name", "modified"} {
		var walked []string
		for offset := 0; offset < 3; offset++ {
			req := httptest.NewRequest(http.MethodGet,
				"/api/rbac/v1/roles/?display_name=Same&limit=1&order_by="+order+"&offset="+itoa(offset), nil)
			req.Header.Set("X-Rh-Identity", header)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			var body struct {
				Data []struct {
					UUID string `json:"uuid"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Data) != 1 {
				t.Fatalf("order %s offset %d: %v %d items (body: %s)", order, offset, err, len(body.Data), rec.Body.String())
			}
			walked = append(walked, body.Data[0].UUID)
		}
		if strings.Join(walked, ",") != "r-tie-1,r-tie-2,r-tie-3" {
			t.Errorf("order_by=%s walk = %v, want each tied role once in uuid order", order, walked)
		}
	}
}
