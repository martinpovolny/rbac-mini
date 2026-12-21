package server

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// The user-detail page (rbac-ui users/User.tsx) lists a user's roles with
// GET /roles/?username=<user>&add_fields=groups_in. Upstream
// (management/querysets.py get_role_queryset) returns that user's effective
// roles: the roles of the groups they belong to, the platform-default group,
// and for org admins the admin-default group. scope=principal without
// username means the caller.

// seedUserRoles: org roles roleA (groupA, test_user), roleB (groupB, bob),
// and groupA, roleC (no group); public platformRole (platform-default group) and
// adminRole (admin-default group); users bob (groupB), carol (org admin, no
// groups) and dave (inactive, groupB).
func seedUserRoles(t *testing.T, s *Server) {
	t.Helper()
	exec := func(q string) {
		t.Helper()
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	org := `(SELECT id FROM tenants WHERE org_id='100001')`
	exec(`INSERT INTO tenants(org_id, tenant_name, ready)
		SELECT 'public-test', 'public', 1 WHERE NOT EXISTS (SELECT 1 FROM tenants WHERE tenant_name='public')`)
	public := `(SELECT id FROM tenants WHERE tenant_name='public')`
	role := func(uuid, name, tenant string) {
		exec(`INSERT INTO roles(uuid, name, display_name, created, modified, tenant_id) VALUES('` + uuid + `','` + name + `','` + name + `','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',` + tenant + `)`)
	}
	group := func(uuid, name, flags, tenant, roleUUID string) {
		exec(`INSERT INTO groups(uuid, name, platform_default, admin_default, tenant_id) VALUES('` + uuid + `','` + name + `',` + flags + `,` + tenant + `)`)
		exec(`INSERT INTO policies(uuid, name, group_id, tenant_id) VALUES('pol-` + uuid + `','pol-` + uuid + `',(SELECT id FROM groups WHERE uuid='` + uuid + `'),` + tenant + `)`)
		exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES((SELECT id FROM policies WHERE uuid='pol-` + uuid + `'),(SELECT id FROM roles WHERE uuid='` + roleUUID + `'))`)
	}
	member := func(groupUUID, principalUUID string) {
		exec(`INSERT INTO group_principals(group_id, principal_id) VALUES((SELECT id FROM groups WHERE uuid='` + groupUUID + `'),(SELECT id FROM principals WHERE uuid='` + principalUUID + `'))`)
	}
	role("r-b", "roleB", org)
	role("r-c", "roleC", org)
	role("r-platform", "platformRole", public)
	role("r-admin", "adminRole", public)
	group("g-b", "groupB", "0, 0", org, "r-b")
	group("g-platform", "Default access", "1, 0", public, "r-platform")
	group("g-admin", "Default admin access", "0, 1", public, "r-admin")
	exec(`INSERT INTO principals(uuid, username, is_org_admin, is_active, tenant_id) VALUES('pu-bob','bob',0,1,` + org + `)`)
	exec(`INSERT INTO principals(uuid, username, is_org_admin, is_active, tenant_id) VALUES('pu-carol','carol',1,1,` + org + `)`)
	exec(`INSERT INTO principals(uuid, username, is_org_admin, is_active, tenant_id) VALUES('pu-dave','dave',0,0,` + org + `)`)
	member("g-b", "pu-bob")
	member("g-b", "pu-dave")
	// groupA (test_user) also holds roleB, so the org-wide groups_in of roleB
	// (groupA, groupB) differs from bob's (groupB).
	exec(`INSERT INTO policy_roles(policy_id, role_id) VALUES((SELECT id FROM policies WHERE uuid='pol-a'),(SELECT id FROM roles WHERE uuid='r-b'))`)
}

func sortedNames(roles map[string]listedRole) string {
	names := make([]string, 0, len(roles))
	for n := range roles {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// TestRolesListUsername: username= lists that user's effective roles; an
// unknown or inactive user has none; matching is case-insensitive.
func TestRolesListUsername(t *testing.T) {
	s, header := testServerSeeded(t) // caller test_user, org admin
	seedUserRoles(t, s)
	cases := []struct{ query, want string }{
		{"&username=bob", "platformRole,roleB"},
		{"&username=BOB", "platformRole,roleB"},
		{"&username=carol", "adminRole,platformRole"},
		{"&username=dave", ""},
		{"&username=nobody", ""},
		// scope=principal without username: the caller (test_user, org admin).
		{"&scope=principal", "adminRole,platformRole,roleA,roleB"},
		{"&scope=PRINCIPAL&username=bob", "platformRole,roleB"},
		// No username: the whole org list, unchanged.
		{"&scope=org_id&name=role", "adminRole,platformRole,roleA,roleB,roleC"},
	}
	for _, c := range cases {
		code, roles, body := listRoles(t, s, header, c.query)
		if code != http.StatusOK {
			t.Errorf("%s: status %d (body: %s)", c.query, code, body)
			continue
		}
		// listRoles adds system=false; system roles are not part of this fixture.
		if got := sortedNames(roles); got != c.want {
			t.Errorf("%s = %q, want %q", c.query, got, c.want)
		}
	}
}

// TestRolesListUsernameGroupsIn: groups_in for a username lists only that
// user's groups holding the role (the user-detail page's Groups column).
func TestRolesListUsernameGroupsIn(t *testing.T) {
	s, header := testServerSeeded(t)
	seedUserRoles(t, s)
	code, roles, body := listRoles(t, s, header, "&username=bob&add_fields=groups_in,groups_in_count")
	if code != http.StatusOK {
		t.Fatalf("status %d (body: %s)", code, body)
	}
	groupNames := func(r listedRole) string {
		if r.GroupsIn == nil {
			return "<absent>"
		}
		var n []string
		for _, g := range *r.GroupsIn {
			n = append(n, g.Name)
		}
		return strings.Join(n, ",")
	}
	if got := groupNames(roles["roleB"]); got != "groupB" || intOf(roles["roleB"].GroupsInCount) != 1 {
		t.Errorf("roleB groups_in = %s (count %d), want groupB", got, intOf(roles["roleB"].GroupsInCount))
	}
	if got := groupNames(roles["platformRole"]); got != "Default access" {
		t.Errorf("platformRole groups_in = %s, want Default access", got)
	}
}

// TestRolesListScopeInvalid: upstream's 400 for an unknown scope.
func TestRolesListScopeInvalid(t *testing.T) {
	s, header := testServerSeeded(t)
	code, _, body := listRoles(t, s, header, "&scope=tenant")
	if code != http.StatusBadRequest || !strings.Contains(body, "scope query parameter value 'tenant' is invalid. ['org_id', 'principal'] are valid inputs.") {
		t.Errorf("status %d body %s, want 400 with upstream's message", code, body)
	}
}

// TestRolesListUsernameNeedsRoleRead: the open GET /roles/?system=true must
// not show another user's roles to a caller without rbac:role:read.
func TestRolesListUsernameNeedsRoleRead(t *testing.T) {
	s, _ := testServerSeeded(t)
	seedUserRoles(t, s)
	grantRBAC(t, s.db, "plain", false) // a principal with no RBAC grants
	header := mint(t, "100001", "plain", false)
	for query, want := range map[string]int{
		"/api/rbac/v1/roles/?system=true":              http.StatusOK,
		"/api/rbac/v1/roles/?system=true&username=bob": http.StatusForbidden,
	} {
		code := do(t, s, header, query)
		if code != want {
			t.Errorf("%s: status %d, want %d", query, code, want)
		}
	}
}

func do(t *testing.T, s *Server, header, path string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec.Code
}
