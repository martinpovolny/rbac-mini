package server

import (
	"net/http"
	"strings"
	"testing"

	"rbac-go/internal/seed"
)

func TestBootstrapServiceAccountCanReceiveAdditionalRoles(t *testing.T) {
	s, admin := testServerSeeded(t)
	if err := seed.Seed(s.db); err != nil {
		t.Fatal(err)
	}
	const reporterClient = "cost-mgmt-operator"
	const reporterName = "service-account-" + reporterClient
	bootstrap := func(org, username string) {
		t.Helper()
		if err := seed.Bootstrap(s.db, org, "1111111", []string{username}); err != nil {
			t.Fatal(err)
		}
	}
	bootstrap("100001", reporterName)
	bootstrap("100002", "foreign-reporter")

	reporter := mintServiceAccount(t, "100001", reporterClient)
	request := func(method, path, header, body string, status int) string {
		t.Helper()
		rec := send(t, s, method, path, header, body)
		if rec.Code != status {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, rec.Code, status, rec.Body.String())
		}
		return rec.Body.String()
	}
	const readPermission = "cost-management:aws.account:read"
	checkAccess := func(wantAdditionalGrant bool) {
		t.Helper()
		body := request(http.MethodGet, "/api/rbac/v1/access/?application=sources,cost-management", reporter, "", http.StatusOK)
		if !strings.Contains(body, `"permission":"sources:*:*"`) {
			t.Fatalf("bootstrap Sources grant missing: %s", body)
		}
		if strings.Contains(body, `"permission":"`+readPermission+`"`) != wantAdditionalGrant {
			t.Fatalf("additional grant present should be %t: %s", wantAdditionalGrant, body)
		}
	}
	checkAccess(false)

	list := request(http.MethodGet, "/api/rbac/v1/principals/?type=service-account", admin, "", http.StatusOK)
	if !strings.Contains(list, reporterName) || strings.Contains(list, "foreign-reporter") || strings.Contains(list, "test_user") {
		t.Fatalf("unexpected service-account list: %s", list)
	}

	const groupFilter = "/api/rbac/v1/groups/?service_account="
	checkGroups := func(wantExtra bool) {
		t.Helper()
		groups := request(http.MethodGet, groupFilter+"SERVICE-ACCOUNT-COST-MGMT-OPERATOR", admin, "", http.StatusOK)
		if !strings.Contains(groups, "Cost Management reporting service accounts") || strings.Contains(groups, "groupA") ||
			strings.Contains(groups, "Extra reporting access") != wantExtra {
			t.Fatalf("unexpected groups for service account: %s", groups)
		}
	}
	checkGroups(false)
	for _, name := range []string{"foreign-reporter", "test_user"} {
		groups := request(http.MethodGet, groupFilter+name, admin, "", http.StatusOK)
		if !strings.Contains(groups, `"count":0`) {
			t.Fatalf("expected no service-account groups for %s: %s", name, groups)
		}
	}

	groupID := createGroup(t, s, admin, "Extra reporting access")
	roleID := createRole(t, s, admin, "Read AWS accounts", readPermission)
	groupPath := "/api/rbac/v1/groups/" + groupID
	request(http.MethodPost, groupPath+"/roles/", admin, `{"roles":["`+roleID+`"]}`, http.StatusOK)

	membersPath := groupPath + "/principals/"
	serviceMembers := membersPath + "?principal_type=service-account"
	body := `{"usernames":["` + reporterName + `"]}`
	request(http.MethodPost, membersPath, admin, body, http.StatusNotFound)
	request(http.MethodPost, membersPath+"?principal_type=all", admin, body, http.StatusBadRequest)
	request(http.MethodPost, serviceMembers, reporter, body, http.StatusForbidden)
	grantRBAC(t, s.db, "group-delegate", false, "rbac:group:write", "rbac:principal:write")
	request(http.MethodPost, serviceMembers, mint(t, "100001", "group-delegate", false), body, http.StatusForbidden)
	request(http.MethodPost, serviceMembers, admin, `{"usernames":["`+reporterName+`","foreign-reporter"]}`, http.StatusNotFound)
	request(http.MethodPost, serviceMembers, admin, `{"usernames":["test_user"]}`, http.StatusNotFound)
	checkAccess(false)

	request(http.MethodPost, serviceMembers, admin, body, http.StatusOK)
	members := request(http.MethodGet, serviceMembers, admin, "", http.StatusOK)
	if !strings.Contains(members, reporterName) {
		t.Fatalf("service account missing from group: %s", members)
	}
	filtered := request(http.MethodGet, serviceMembers+"&principal_username=other", admin, "", http.StatusOK)
	if strings.Contains(filtered, reporterName) {
		t.Fatalf("username filter included unrelated member: %s", filtered)
	}
	checkAccess(true)
	checkGroups(true)
	bootstrap("100001", reporterName)
	checkAccess(true)
	request(http.MethodDelete, serviceMembers, admin, body, http.StatusNoContent)
	checkAccess(false)
	checkGroups(false)
}
