package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rbac-go/internal/seed"
	"rbac-go/internal/testdb"
)

const reportingAccountsPath = "/api/rbac/v1/service-accounts/"
const reportingIssuer = "https://keycloak.example.test/realms/kubernetes"

func reportingIdentity(org, issuer, subject, clientID string) string {
	body, _ := json.Marshal(map[string]any{"identity": map[string]any{
		"type": "ServiceAccount", "org_id": org,
		"user": map[string]any{"username": "test_user", "is_org_admin": true},
		"service_account": map[string]string{
			"client_id": clientID, "username": "test_user", "issuer": issuer, "subject": subject,
		},
	}})
	return base64.StdEncoding.EncodeToString(body)
}

func requireStatus(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("HTTP %d, want %d. Response %s", rec.Code, status, rec.Body)
	}
}

func TestReportingAccountLifecycle(t *testing.T) {
	db := testdb.Open(t)
	seedAccess(t, db)
	if err := seed.Seed(db); err != nil {
		t.Fatal(err)
	}
	var roleID string
	if err := db.QueryRow("SELECT uuid FROM roles WHERE name = 'Sources administrator'").Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	s := New(db)
	admin := mint(t, "100001", "test_user", true)
	reporter := reportingIdentity("100001", reportingIssuer, "source-subject-01", "cmmo-east")
	registration := "{\"issuer\":\"" + reportingIssuer + "\",\"subject\":\"source-subject-01\",\"clientId\":\"cmmo-east\"}"
	requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, reporter, registration), http.StatusForbidden)

	created := send(t, s, http.MethodPost, reportingAccountsPath, admin, registration)
	requireStatus(t, created, http.StatusCreated)
	var account struct{ ID string }
	if err := json.Unmarshal(created.Body.Bytes(), &account); err != nil || account.ID == "" {
		t.Fatalf("invalid account response: %s (%v)", created.Body, err)
	}
	requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, admin, registration), http.StatusConflict)
	requireStatus(t, send(t, s, http.MethodGet, reportingAccountsPath+account.ID+"/", admin, ""), http.StatusOK)
	requireStatus(t, send(t, s, http.MethodGet, reportingAccountsPath+account.ID+"/", reporter, ""), http.StatusForbidden)
	requireStatus(t, send(t, s, http.MethodPatch, reportingAccountsPath+account.ID+"/", admin, "{\"is_active\":true}"), http.StatusBadRequest)
	requireStatus(t, send(t, s, http.MethodPatch, reportingAccountsPath+account.ID+"/", mint(t, "100002", "foreign-admin", true), "{\"is_active\":false}"), http.StatusNotFound)
	requireStatus(t, send(t, s, http.MethodGet, reportingAccountsPath+account.ID+"/",
		mint(t, "100002", "foreign-admin", true), ""), http.StatusNotFound)
	if list := send(t, s, http.MethodGet, "/api/rbac/v1/principals/?type=service-account&usernames=cmmo&match_criteria=partial", admin, ""); list.Code != http.StatusOK ||
		!strings.Contains(list.Body.String(), "cmmo-east") {
		t.Fatalf("registered account missing from typed identifier search: %d %s", list.Code, list.Body)
	}

	checkGrant := func(t *testing.T, header string, sources bool) {
		t.Helper()
		rec := send(t, s, http.MethodGet, "/api/rbac/v1/access/", header, "")
		requireStatus(t, rec, http.StatusOK)
		if strings.Contains(rec.Body.String(), "sources:*:*") != sources || strings.Contains(rec.Body.String(), "cost-management:") {
			t.Fatalf("unexpected reporting grants: %s", rec.Body)
		}
	}
	checkGrant(t, reporter, false)

	groupResponse := send(t, s, http.MethodPost, "/api/rbac/v1/groups/", admin, "{\"name\":\"Reporting\"}")
	requireStatus(t, groupResponse, http.StatusCreated)
	var group struct{ UUID string }
	if err := json.Unmarshal(groupResponse.Body.Bytes(), &group); err != nil || group.UUID == "" {
		t.Fatalf("invalid group response: %s (%v)", groupResponse.Body, err)
	}
	groupPath := "/api/rbac/v1/groups/" + group.UUID
	membership := "{\"principals\":[{\"type\":\"service-account\",\"clientId\":\"cmmo-east\"}]}"
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/principals/", admin, membership), http.StatusBadRequest)
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/roles/", admin, "{\"roles\":[\""+roleID+"\"]}"), http.StatusOK)
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/principals/", mint(t, "100001", "test_user", false), membership), http.StatusForbidden)
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/principals/", admin, membership), http.StatusOK)
	checkGrant(t, reporter, true)
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/principals/", admin,
		"{\"principals\":[{\"type\":\"service-account\",\"clientId\":\"missing\"}],\"usernames\":[\"test_user\"]}"), http.StatusNotFound)
	if rec := send(t, s, http.MethodGet, groupPath+"/principals/", admin, ""); strings.Contains(rec.Body.String(), "test_user") {
		t.Fatalf("failed batch added a human member: %s", rec.Body)
	}

	for name, token := range map[string]string{
		"other tenant":     reportingIdentity("100002", reportingIssuer, "source-subject-01", "cmmo-east"),
		"recreated client": reportingIdentity("100001", reportingIssuer, "new-subject", "cmmo-east"),
		"other issuer":     reportingIdentity("100001", "https://another.example.test/realms/kubernetes", "source-subject-01", "cmmo-east"),
		"other client ID":  reportingIdentity("100001", reportingIssuer, "source-subject-01", "cmmo-west"),
	} {
		t.Run(name, func(t *testing.T) { checkGrant(t, token, false) })
	}
	requireStatus(t, send(t, s, http.MethodGet, "/api/rbac/v1/principals/", reporter, ""), http.StatusForbidden)
	requireStatus(t, send(t, s, http.MethodDelete, groupPath+"/principals/?serviceAccounts=cmmo-east", admin, ""), http.StatusOK)
	checkGrant(t, reporter, false)
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/principals/", admin, membership), http.StatusOK)

	requireStatus(t, send(t, s, http.MethodPatch, reportingAccountsPath+account.ID+"/", admin, "{\"is_active\":false}"), http.StatusOK)
	checkGrant(t, reporter, false)
	requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, admin, registration), http.StatusConflict)
	replacement := strings.Replace(registration, "source-subject-01", "new-subject", 1)
	requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, admin, replacement), http.StatusCreated)
	newReporter := reportingIdentity("100001", reportingIssuer, "new-subject", "cmmo-east")
	checkGrant(t, newReporter, false)
	requireStatus(t, send(t, s, http.MethodPost, groupPath+"/principals/", admin, membership), http.StatusOK)
	checkGrant(t, newReporter, true)
	checkGrant(t, reporter, false)
}

func TestReportingAccountRegistrationValidation(t *testing.T) {
	db := testdb.Open(t)
	s := New(db)
	admin := mint(t, "100009", "new-org-admin", true)
	for _, body := range []string{
		"not JSON",
		"{\"issuer\":\"invalid\",\"subject\":\"subject\",\"clientId\":\"cmmo-east\"}",
		"{\"issuer\":\"https://keycloak.example.test/realms/kubernetes\",\"subject\":\"\",\"clientId\":\"cmmo-east\"}",
		"{\"issuer\":\"https://keycloak.example.test/realms/kubernetes\",\"subject\":\"subject\",\"clientId\":\"cmmo,east\"}",
	} {
		requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, admin, body), http.StatusBadRequest)
	}

	registration := "{\"issuer\":\"" + reportingIssuer + "\",\"subject\":\"subject\",\"clientId\":\"cmmo-east\"}"
	requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, "", registration), http.StatusUnauthorized)
	requireStatus(t, send(t, s, http.MethodPost, reportingAccountsPath, admin, registration), http.StatusCreated)

	partial := reportingIdentity("100009", reportingIssuer, "", "cmmo-east")
	rec := send(t, s, http.MethodGet, "/api/rbac/v1/access/", partial, "")
	requireStatus(t, rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), "\"data\":[]") {
		t.Fatalf("incomplete binding must have no grants: %s", rec.Body)
	}
}
