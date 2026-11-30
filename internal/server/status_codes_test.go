package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"rbac-go/internal/store"
	"rbac-go/internal/testdb"
)

// errorsEnvelope decodes the v1 {"errors":[{"detail","status"}]} body.
func errorsEnvelope(t *testing.T, body []byte) (detail, status string) {
	t.Helper()
	var env struct {
		Errors []struct {
			Detail string `json:"detail"`
			Status string `json:"status"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.Errors) != 1 {
		t.Fatalf("body %q is not a single-entry v1 errors envelope (err=%v)", body, err)
	}
	return env.Errors[0].Detail, env.Errors[0].Status
}

// TestStoreUnavailableIs503: with the store closed (unreachable), API handlers
// answer 503 with the v1 errors envelope instead of an opaque 500.
func TestStoreUnavailableIs503(t *testing.T) {
	db := testdb.Open(t)
	s := New(db)
	header := mint(t, "100001", "test_user", false)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	missing := "00000000-0000-4000-8000-0000000000cc"

	for _, path := range []string{
		"/api/rbac/v1/access/?application=cost-management",
		"/api/rbac/v1/principals/",
		"/api/rbac/v1/groups/",
		"/api/rbac/v1/roles/",
		"/api/rbac/v1/permissions/",
		"/api/rbac/v1/groups/" + missing + "/roles/",
		"/api/rbac/v1/groups/" + missing + "/principals/",
		"/api/rbac/v1/groups/" + missing + "/",
		"/api/rbac/v1/roles/" + missing + "/",
		"/api/rbac/v1/roles/" + missing + "/access/",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s: status = %d, want 503 (body: %s)", path, rec.Code, rec.Body.String())
			continue
		}
		if _, status := errorsEnvelope(t, rec.Body.Bytes()); status != "503" {
			t.Errorf("GET %s: envelope status = %q, want 503", path, status)
		}
	}

	// Write paths classify the same way.
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/rbac/v1/groups/", `{"name":"g"}`},
		{http.MethodPost, "/api/rbac/v1/groups/" + missing + "/roles/", `{"roles":["x"]}`},
		{http.MethodPost, "/api/rbac/v1/groups/" + missing + "/principals/", `{"usernames":["x"]}`},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("X-Rh-Identity", header)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s: status = %d, want 503 (body: %s)", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
}

// TestUnexpectedErrorIs500: a store error that is not an availability problem
// (the tenants table is gone while the connection is healthy) stays a 500
// "unexpected error".
func TestUnexpectedErrorIs500(t *testing.T) {
	db := testdb.Open(t)
	s := New(db)
	header := mint(t, "100001", "test_user", false)
	if _, err := db.Exec(`ALTER TABLE tenants RENAME TO tenants_gone`); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		"/api/rbac/v1/access/?application=cost-management",
		"/api/rbac/v1/groups/",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Rh-Identity", header)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("GET %s: status = %d, want 500 (body: %s)", path, rec.Code, rec.Body.String())
		}
		if detail, status := errorsEnvelope(t, rec.Body.Bytes()); detail != "unexpected error" || status != "500" {
			t.Errorf("GET %s: detail=%q status=%q, want unexpected error / 500", path, detail, status)
		}
	}
}

// TestPermissionOptionsStoreErrorIsNot400 proves the permission-options
// handler separates an invalid field (400) from a store failure (500/503):
// with the permissions table gone, a valid field must not be reported as
// "invalid field".
func TestPermissionOptionsStoreErrorIsNot400(t *testing.T) {
	db := testdb.Open(t)
	s := New(db)
	header := mint(t, "100001", "test_user", false)
	if _, err := db.Exec(`ALTER TABLE permissions RENAME TO permissions_gone`); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/rbac/v1/permissions/options/?field=application", nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body: %s)", rec.Code, rec.Body.String())
	}
	if detail, status := errorsEnvelope(t, rec.Body.Bytes()); detail != "unexpected error" || status != "500" {
		t.Errorf("detail=%q status=%q, want unexpected error / 500", detail, status)
	}
}

// TestGroupWritesCrossTenantRoleIs404: the 404 for an unknown role stays
// tenant-scoped — another tenant's role UUID is indistinguishable from a
// missing one.
func TestGroupWritesCrossTenantRoleIs404(t *testing.T) {
	s, headerA, _, _, roleB := seedTwoOrgs(t)
	groupA := groupUUID(t, s, headerA, "groupA")

	code, body := getJSON(t, s, headerA, http.MethodPost,
		"/api/rbac/v1/groups/"+groupA+"/roles/", `{"roles":["`+roleB+`"]}`)
	if code != http.StatusNotFound {
		t.Errorf("assign other tenant's role: status = %d, want 404 (body: %s)", code, body)
	}
	code, body = getJSON(t, s, headerA, http.MethodDelete,
		"/api/rbac/v1/groups/"+groupA+"/roles/?roles="+roleB, "")
	if code != http.StatusNotFound {
		t.Errorf("remove other tenant's role: status = %d, want 404 (body: %s)", code, body)
	}
}

// TestGroupMembersCrossTenantPrincipalIs404: another tenant's username is an
// unknown principal for this tenant.
func TestGroupMembersCrossTenantPrincipalIs404(t *testing.T) {
	s, headerA, _, _, _ := seedTwoOrgs(t)
	groupA := groupUUID(t, s, headerA, "groupA")

	code, body := getJSON(t, s, headerA, http.MethodPost,
		"/api/rbac/v1/groups/"+groupA+"/principals/", `{"usernames":["other_user"]}`)
	if code != http.StatusNotFound {
		t.Errorf("add other tenant's principal: status = %d, want 404 (body: %s)", code, body)
	}
}

// TestStoreUnavailableClassification pins which errors are availability
// problems (503) and which are real failures (500).
func TestStoreUnavailableClassification(t *testing.T) {
	timeoutErr := &net.OpError{Op: "read", Err: context.DeadlineExceeded}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"plain error", errors.New("boom"), false},
		{"wrapped plain error", fmt.Errorf("query: %w", errors.New("boom")), false},
		{"no rows", sql.ErrNoRows, false},
		{"syntax-like driver error", errors.New("no such table: tenants"), false},
		{"deadline", context.DeadlineExceeded, true},
		{"wrapped deadline", fmt.Errorf("query: %w", context.DeadlineExceeded), true},
		{"bad conn", driver.ErrBadConn, true},
		{"conn done", sql.ErrConnDone, true},
		{"eof", io.EOF, true},
		{"unexpected eof", io.ErrUnexpectedEOF, true},
		{"net op error", timeoutErr, true},
		{"wrapped net error", fmt.Errorf("query: %w", &net.DNSError{Err: "no such host", IsNotFound: true}), true},
		{"closed pool", errors.New("sql: database is closed"), true},
		{"postgres cannot connect now", &pgconn.PgError{Code: "57P03"}, true},
		{"wrapped postgres cannot connect now", fmt.Errorf("query: %w", &pgconn.PgError{Code: "57P03"}), true},
		{"postgres query error", &pgconn.PgError{Code: "42601"}, false},
	}
	for _, tc := range cases {
		if got := store.IsUnavailable(tc.err); got != tc.want {
			t.Errorf("%s: store.IsUnavailable(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// TestWriteStoreError500And503 exercises both outcomes of the helper directly,
// including the unexpected-error branch of the write mappers.
func TestWriteStoreError500And503(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
	}{
		{errors.New("boom"), http.StatusInternalServerError},
		{context.DeadlineExceeded, http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		groupRolesWriteError(rec, c.err)
		if rec.Code != c.code {
			t.Errorf("groupRolesWriteError(%v) = %d, want %d", c.err, rec.Code, c.code)
		}
		rec = httptest.NewRecorder()
		groupMembersError(rec, c.err)
		if rec.Code != c.code {
			t.Errorf("groupMembersError(%v) = %d, want %d", c.err, rec.Code, c.code)
		}
	}
}
