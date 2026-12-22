package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// COST-8763: GET /groups/{uuid}/roles/ must honour exclude=true (the roles the
// group does not hold yet), the role_* filters and order_by, like upstream
// insights-rbac (management/group/view.py obtain_roles,
// obtain_roles_with_exclusion). The RBAC UI enables "Add role" from
// exclude=true&limit=1 meta.count and fills the Add role dialog from
// exclude=true with role_name / role_display_name.

// seedGroupRoleExtras adds an empty group, roleB and roleC (custom, org
// 100001; roleC has a description), and roleX in another org that must never
// be offered. roleA gets display name 'Zeta admin'.
func seedGroupRoleExtras(t *testing.T, s *Server) {
	t.Helper()
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	org := `(SELECT id FROM tenants WHERE org_id='100001')`
	exec(`INSERT INTO groups(uuid, name, created, modified, tenant_id) VALUES('g-empty','emptyGroup','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',` + org + `)`)
	exec(`INSERT INTO roles(uuid, name, display_name, created, modified, tenant_id) VALUES('r-b','roleB','Beta reader','2024-01-02T00:00:00Z','2024-01-02T00:00:00Z',` + org + `)`)
	exec(`INSERT INTO roles(uuid, name, display_name, description, created, modified, tenant_id) VALUES('r-c','roleC','Gamma writer','writes cost models','2024-01-03T00:00:00Z','2024-01-03T00:00:00Z',` + org + `)`)
	// Display names sort differently from names (Beta, Gamma, Zeta vs roleA, B, C).
	exec(`UPDATE roles SET display_name='Zeta admin' WHERE uuid='r-a'`)
	exec(`INSERT INTO tenants(org_id, tenant_name, account_id, ready) VALUES('200002','acct2222222','2222222',1)`)
	exec(`INSERT INTO roles(uuid, name, created, modified, tenant_id) VALUES('r-x','roleX','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',
		(SELECT id FROM tenants WHERE org_id='200002'))`)
}

type groupRolesPage struct {
	Meta struct {
		Count int `json:"count"`
	} `json:"meta"`
	Data []struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	} `json:"data"`
}

func getGroupRoles(t *testing.T, s *Server, header, groupUUID, query string) (int, groupRolesPage, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/groups/"+groupUUID+"/roles/?"+query, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var page groupRolesPage
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec.Code, page, rec.Body.String()
}

func pageNames(p groupRolesPage) []string {
	names := make([]string, 0, len(p.Data))
	for _, d := range p.Data {
		names = append(names, d.Name)
	}
	return names
}

// visibleRoleNames is every role the org can assign: GET /roles/ (org and
// public roles), sorted by name.
func visibleRoleNames(t *testing.T, s *Server, header string) []string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?limit=1000", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("roles list: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(body.Data))
	for _, d := range body.Data {
		names = append(names, d.Name)
	}
	sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
	return names
}

func without(all []string, drop ...string) []string {
	out := []string{}
	for _, n := range all {
		keep := true
		for _, d := range drop {
			if n == d {
				keep = false
			}
		}
		if keep {
			out = append(out, n)
		}
	}
	return out
}

func assignRoles(t *testing.T, s *Server, header, groupUUID string, roleUUIDs ...string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"roles": roleUUIDs})
	req := httptest.NewRequest(http.MethodPost, "/api/rbac/v1/groups/"+groupUUID+"/roles/", strings.NewReader(string(raw)))
	req.Header.Set("X-Rh-Identity", header)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("assign roles: %d %s", rec.Code, rec.Body.String())
	}
}

// TestGroupRolesExcludeEmptyGroup: an empty group offers every assignable
// role, so "Add role" is enabled; the assigned list stays empty.
func TestGroupRolesExcludeEmptyGroup(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	all := visibleRoleNames(t, s, header)

	code, page, body := getGroupRoles(t, s, header, "g-empty", "exclude=true&limit=1000")
	if code != http.StatusOK {
		t.Fatalf("status = %d (body: %s)", code, body)
	}
	if got := pageNames(page); strings.Join(got, ",") != strings.Join(all, ",") || page.Meta.Count != len(all) {
		t.Errorf("exclude=true on an empty group = %v (count %d), want every visible role %v", got, page.Meta.Count, all)
	}
	for _, n := range pageNames(page) {
		if n == "roleX" {
			t.Errorf("another org's role offered: %v", pageNames(page))
		}
	}
	for _, q := range []string{"", "exclude=false", "exclude=FALSE"} {
		code, page, body = getGroupRoles(t, s, header, "g-empty", q)
		if code != http.StatusOK {
			t.Fatalf("%q: status %d, want 200 (body: %s)", q, code, body)
		}
		if page.Meta.Count != 0 || len(page.Data) != 0 {
			t.Errorf("%q: assigned roles of an empty group = %v, want none", q, pageNames(page))
		}
	}
}

// TestGroupRolesExcludePartial: with roleA assigned, exclude=true offers the
// other roles and not roleA; the assigned list shows only roleA.
func TestGroupRolesExcludePartial(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	all := visibleRoleNames(t, s, header)
	assignRoles(t, s, header, "g-empty", "r-a")

	_, page, body := getGroupRoles(t, s, header, "g-empty", "exclude=True&limit=1000")
	want := without(all, "roleA")
	if got := pageNames(page); strings.Join(got, ",") != strings.Join(want, ",") || page.Meta.Count != len(want) {
		t.Errorf("exclude=true = %v (count %d), want %v (body: %s)", got, page.Meta.Count, want, body)
	}
	_, page, _ = getGroupRoles(t, s, header, "g-empty", "")
	if got := pageNames(page); strings.Join(got, ",") != "roleA" || page.Meta.Count != 1 {
		t.Errorf("assigned = %v (count %d), want [roleA]", got, page.Meta.Count)
	}
}

// TestGroupRolesExcludeAllAssigned: nothing left to offer, so "Add role" is
// disabled (meta.count 0).
func TestGroupRolesExcludeAllAssigned(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	// Every assignable role, from the role list (not from the endpoint under test).
	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/roles/?limit=1000", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var roles groupRolesPage
	if err := json.Unmarshal(rec.Body.Bytes(), &roles); err != nil || len(roles.Data) == 0 {
		t.Fatalf("roles list: %v, %d roles (body: %s)", err, len(roles.Data), rec.Body.String())
	}
	var uuids []string
	for _, d := range roles.Data {
		uuids = append(uuids, d.UUID)
	}
	assignRoles(t, s, header, "g-empty", uuids...)
	if _, held, _ := getGroupRoles(t, s, header, "g-empty", "limit=1"); held.Meta.Count != len(uuids) {
		t.Fatalf("assigned count = %d, want %d", held.Meta.Count, len(uuids))
	}

	code, page, body := getGroupRoles(t, s, header, "g-empty", "exclude=true&limit=1")
	if code != http.StatusOK {
		t.Fatalf("status %d, want 200 (body: %s)", code, body)
	}
	if page.Meta.Count != 0 || len(page.Data) != 0 {
		t.Errorf("exclude=true with every role assigned = %v (count %d), want none (body: %s)", pageNames(page), page.Meta.Count, body)
	}
}

// TestGroupRolesExcludeCountIgnoresPaging: the UI's availability probe
// (exclude=true&limit=1) needs the full count, and pages must not overlap.
func TestGroupRolesExcludeCountIgnoresPaging(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	want := without(visibleRoleNames(t, s, header), "roleA")
	assignRoles(t, s, header, "g-empty", "r-a")

	var walked []string
	for offset := 0; offset < len(want); offset++ {
		_, page, body := getGroupRoles(t, s, header, "g-empty", "exclude=true&limit=1&offset="+itoa(offset))
		if page.Meta.Count != len(want) || len(page.Data) != 1 {
			t.Fatalf("offset %d: count %d, %d items, want count %d and 1 item (body: %s)",
				offset, page.Meta.Count, len(page.Data), len(want), body)
		}
		walked = append(walked, page.Data[0].Name)
	}
	if strings.Join(walked, ",") != strings.Join(want, ",") {
		t.Errorf("limit=1 walk = %v, want %v", walked, want)
	}
}

// TestGroupRolesFiltersAndOrder: the Add role dialog's search (role_name,
// role_display_name), role_description, role_system and order_by.
func TestGroupRolesFiltersAndOrder(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	cases := []struct{ query, want string }{
		{"exclude=true&role_name=ROLE", "roleA,roleB,roleC"},
		{"exclude=true&role_display_name=reader", "roleB"},
		{"exclude=true&role_description=COST", "roleC"},
		{"exclude=true&role_system=false&order_by=-name", "roleC,roleB,roleA"},
		{"exclude=true&role_name=role&order_by=-modified", "roleC,roleB,roleA"},
		{"exclude=true&role_name=role&order_by=display_name", "roleB,roleC,roleA"},
		{"exclude=true&order_by=-", ""}, // 400, checked below
	}
	for _, c := range cases[:len(cases)-1] {
		code, page, body := getGroupRoles(t, s, header, "g-empty", c.query+"&limit=100")
		if code != http.StatusOK {
			t.Errorf("%s: status %d (body: %s)", c.query, code, body)
			continue
		}
		if got := strings.Join(pageNames(page), ","); got != c.want || page.Meta.Count != len(pageNames(page)) {
			t.Errorf("%s = %q (count %d), want %q", c.query, got, page.Meta.Count, c.want)
		}
	}
}

// TestGroupRolesAssignedModeFilters: without exclude, the filters and
// order_by apply to the roles the group holds (groupA holds roleA and roleB).
func TestGroupRolesAssignedModeFilters(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	assignRoles(t, s, header, "g-a", "r-b")
	cases := []struct{ query, want string }{
		{"", "roleA,roleB"},
		{"role_name=roleB", "roleB"},             // excludes held roleA
		{"role_display_name=zeta", "roleA"},      // excludes held roleB
		{"role_name=roleC", ""},                  // roleC is not held
		{"order_by=-name", "roleB,roleA"},        // ordering of held roles
		{"order_by=display_name", "roleB,roleA"}, // Beta reader < Zeta admin
	}
	for _, c := range cases {
		code, page, body := getGroupRoles(t, s, header, "g-a", c.query)
		if code != http.StatusOK {
			t.Errorf("%q: status %d (body: %s)", c.query, code, body)
			continue
		}
		if got := strings.Join(pageNames(page), ","); got != c.want || page.Meta.Count != len(page.Data) {
			t.Errorf("%q = %q (count %d), want %q", c.query, got, page.Meta.Count, c.want)
		}
	}
}

// TestGroupRolesFiltersAreLiteral: % and _ in a contains filter match
// themselves, not any text (role list and group roles).
func TestGroupRolesFiltersAreLiteral(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	for _, n := range []string{"cost_admin", "costXadmin", "cost%rate"} {
		if _, err := s.db.Exec(`INSERT INTO roles(uuid, name, display_name, tenant_id) VALUES(?, ?, ?,
			(SELECT id FROM tenants WHERE org_id='100001'))`, "r-"+n, n, n); err != nil {
			t.Fatal(err)
		}
	}
	for query, want := range map[string]string{
		"exclude=true&role_name=cost_admin":      "cost_admin",
		"exclude=true&role_display_name=cost%25": "cost%rate",
		"exclude=true&role_name=%25":             "cost%rate",
		"exclude=true&role_name=_":               "cost_admin",
	} {
		code, page, body := getGroupRoles(t, s, header, "g-empty", query)
		if code != http.StatusOK || strings.Join(pageNames(page), ",") != want {
			t.Errorf("%s = %d %v, want %s (body: %s)", query, code, pageNames(page), want, body)
		}
	}
	code, roles, body := listRoles(t, s, header, "&name=cost_admin")
	if code != http.StatusOK || sortedNames(roles) != "cost_admin" {
		t.Errorf("role list name=cost_admin = %d %s, want cost_admin (body: %s)", code, sortedNames(roles), body)
	}
}

// TestGroupRolesInvalidParams: upstream's 400 messages.
func TestGroupRolesInvalidParams(t *testing.T) {
	s, header := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	cases := map[string]string{
		"exclude=yes":       "exclude query parameter value 'yes' is invalid. ['true', 'false'] are valid inputs.",
		"role_system=maybe": "role_system query parameter value 'maybe' is invalid.",
		"order_by=uuid":     "uuid is not a valid ordering field.",
		"order_by=-":        "- is not a valid ordering field.",
	}
	for q, want := range cases {
		code, _, body := getGroupRoles(t, s, header, "g-empty", q)
		if code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%s: status %d body %s, want 400 containing %q", q, code, body, want)
		}
	}
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// TestGroupRolesExcludeNeedsRoleRead: group read alone lists the roles a
// group holds, but the exclude=true candidates (roles outside the group) need
// the role list too, as upstream (get_role_queryset): otherwise the list is
// empty, not the names GET /roles/ would hide.
func TestGroupRolesExcludeNeedsRoleRead(t *testing.T) {
	s, _ := testServerSeeded(t)
	seedGroupRoleExtras(t, s)
	grantRBAC(t, s.db, "groupreader", false, "rbac:group:read")
	grantRBAC(t, s.db, "bothreader", false, "rbac:group:read", "rbac:role:read")
	groupReader := mint(t, "100001", "groupreader", false)
	bothReader := mint(t, "100001", "bothreader", false)

	code, page, body := getGroupRoles(t, s, groupReader, "g-a", "exclude=true&limit=100")
	if code != http.StatusOK || page.Meta.Count != 0 || len(page.Data) != 0 {
		t.Errorf("group read only, exclude=true = %d %v (count %d), want 200 and none (body: %s)", code, pageNames(page), page.Meta.Count, body)
	}
	code, page, body = getGroupRoles(t, s, groupReader, "g-a", "")
	if code != http.StatusOK || strings.Join(pageNames(page), ",") != "roleA" {
		t.Errorf("group read only, assigned = %d %v, want roleA (body: %s)", code, pageNames(page), body)
	}
	if code, _, body = getGroupRoles(t, s, groupReader, "no-such-group", "exclude=true"); code != http.StatusNotFound {
		t.Errorf("group read only, unknown group: status %d, want 404 (body: %s)", code, body)
	}
	code, page, body = getGroupRoles(t, s, bothReader, "g-a", "exclude=true&role_name=role&limit=100")
	// grantRBAC gives each test user its own role (role-<username>) outside
	// groupA. Compare as a set: Postgres collation ignores the hyphen when
	// sorting, SQLite does not.
	want := "role-bothreader,role-groupreader,roleB,roleC"
	got := pageNames(page)
	sort.Strings(got)
	if code != http.StatusOK || strings.Join(got, ",") != want {
		t.Errorf("group and role read, exclude=true = %d %v, want %s (body: %s)", code, pageNames(page), want, body)
	}
}
