package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"rbac-go/internal/seed"
)

// membershipFixture seeds org 100001 with the bootstrap reporting group
// (system) holding two service accounts, and an ordinary group.
func membershipFixture(t *testing.T) (s *Server, admin string, request func(method, path, header, body string, status int) string) {
	t.Helper()
	s, admin = testServerSeeded(t)
	if err := seed.Seed(s.db); err != nil {
		t.Fatal(err)
	}
	if err := seed.Bootstrap(s.db, "100001", "1111111", []string{"cost-mgmt-operator", "extra-reporter"}); err != nil {
		t.Fatal(err)
	}
	request = func(method, path, header, body string, status int) string {
		t.Helper()
		rec := send(t, s, method, path, header, body)
		if rec.Code != status {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, rec.Code, status, rec.Body.String())
		}
		return rec.Body.String()
	}
	return s, admin, request
}

func groupUUIDByName(t *testing.T, s *Server, name string) string {
	t.Helper()
	var id string
	if err := s.db.QueryRow(`SELECT g.uuid FROM groups g JOIN tenants t ON t.id = g.tenant_id
		WHERE g.name = ? AND t.org_id = '100001'`, name).Scan(&id); err != nil {
		t.Fatalf("group %q: %v", name, err)
	}
	return id
}

// TestSystemGroupMembershipIsProtected: like upstream protect_special_groups,
// principals cannot be added to or removed from system groups.
func TestSystemGroupMembershipIsProtected(t *testing.T) {
	s, admin, request := membershipFixture(t)
	reporting := "/api/rbac/v1/groups/" + groupUUIDByName(t, s, seed.ReportingGroupName) + "/principals/"
	reporter := `{"usernames":["cost-mgmt-operator"]}`

	cases := []struct{ method, path, body, want string }{
		{http.MethodPost, reporting + "?principal_type=service-account", `{"usernames":["extra-reporter"]}`, "ADD cannot be performed on system groups."},
		{http.MethodDelete, reporting + "?principal_type=service-account", reporter, "REMOVE cannot be performed on system groups."},
		{http.MethodDelete, reporting + "?service-accounts=cost-mgmt-operator", "", "REMOVE cannot be performed on system groups."},
	}
	for _, tc := range cases {
		if body := request(tc.method, tc.path, admin, tc.body, http.StatusBadRequest); !strings.Contains(body, tc.want) {
			t.Errorf("%s %s: body %s, want %q", tc.method, tc.path, body, tc.want)
		}
	}
	members := request(http.MethodGet, reporting+"?principal_type=service-account", admin, "", http.StatusOK)
	if !strings.Contains(members, "cost-mgmt-operator") || !strings.Contains(members, "extra-reporter") {
		t.Fatalf("system group membership changed: %s", members)
	}
}

// TestRemoveGroupPrincipalsByQuery: DELETE accepts upstream's comma-separated
// usernames= and service-accounts= parameters, applies them atomically, and
// answers 204.
func TestRemoveGroupPrincipalsByQuery(t *testing.T) {
	s, admin, request := membershipFixture(t)
	team := "/api/rbac/v1/groups/" + createGroup(t, s, admin, "Reporting team") + "/principals/"
	request(http.MethodPost, team, admin, `{"usernames":["test_user"]}`, http.StatusOK)
	request(http.MethodPost, team+"?principal_type=service-account", admin,
		`{"usernames":["cost-mgmt-operator","extra-reporter"]}`, http.StatusOK)
	members := func() string {
		return request(http.MethodGet, team+"?principal_type=all&limit=20", admin, "", http.StatusOK)
	}

	grantRBAC(t, s.db, "group-delegate", false, "rbac:group:write", "rbac:principal:write")
	delegate := mint(t, "100001", "group-delegate", false)
	request(http.MethodDelete, team+"?service-accounts=cost-mgmt-operator", delegate, "", http.StatusForbidden)

	request(http.MethodDelete, team+"?usernames=test_user&service-accounts=cost-mgmt-operator,ghost", admin, "", http.StatusNotFound)
	if got := members(); !strings.Contains(got, "test_user") || !strings.Contains(got, "cost-mgmt-operator") {
		t.Fatalf("failed DELETE removed members: %s", got)
	}

	if body := request(http.MethodDelete, team+"?usernames=TEST_USER&service-accounts=cost-mgmt-operator,%20", admin, "", http.StatusNoContent); body != "" {
		t.Fatalf("204 response has a body: %q", body)
	}
	got := members()
	if strings.Contains(got, "test_user") || strings.Contains(got, "cost-mgmt-operator") || !strings.Contains(got, "extra-reporter") {
		t.Fatalf("members after DELETE: %s", got)
	}
}

// TestGroupPrincipalsUsernameContains: principal_username is a case-insensitive
// substring filter for users and service accounts, with wildcards literal.
func TestGroupPrincipalsUsernameContains(t *testing.T) {
	s, admin, request := membershipFixture(t)
	team := "/api/rbac/v1/groups/" + createGroup(t, s, admin, "Reporting team") + "/principals/"
	request(http.MethodPost, team, admin, `{"usernames":["test_user"]}`, http.StatusOK)
	request(http.MethodPost, team+"?principal_type=service-account", admin,
		`{"usernames":["cost-mgmt-operator","extra-reporter"]}`, http.StatusOK)

	cases := []struct {
		query      string
		want, deny []string
	}{
		{"principal_username=EST_U", []string{"test_user"}, nil},
		{"principal_username=" + url.QueryEscape("es%"), nil, []string{"test_user"}},
		{"principal_type=service-account&principal_username=MGMT", []string{"cost-mgmt-operator"}, []string{"extra-reporter"}},
		{"principal_type=service-account&principal_username=reporter", []string{"extra-reporter"}, []string{"cost-mgmt-operator"}},
	}
	for _, tc := range cases {
		body := request(http.MethodGet, team+"?"+tc.query, admin, "", http.StatusOK)
		for _, name := range tc.want {
			if !strings.Contains(body, `"`+name+`"`) {
				t.Errorf("%s: missing %s in %s", tc.query, name, body)
			}
		}
		for _, name := range tc.deny {
			if strings.Contains(body, `"`+name+`"`) {
				t.Errorf("%s: unexpected %s in %s", tc.query, name, body)
			}
		}
	}
}
