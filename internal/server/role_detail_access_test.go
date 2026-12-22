package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// COST-8767: GET /roles/{uuid}/ must always carry "access" as an array. For
// a role without grants it omitted the field (omitempty), and rbac-ui's Add
// permissions wizard (AddRolePermissionWizard onSubmit, role.access.map)
// threw before sending the update. The assertions read the raw JSON: a
// missing field, null and [] all decode to a zero-length Go slice.

func roleRequest(t *testing.T, s *Server, header, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Rh-Identity", header)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// rawField returns the raw JSON of key in a JSON object, and whether it is present.
func rawField(t *testing.T, body, key string) (string, bool) {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	raw, ok := obj[key]
	return string(raw), ok
}

func requireEmptyAccess(t *testing.T, what, body string) {
	t.Helper()
	raw, ok := rawField(t, body, "access")
	if !ok {
		t.Errorf("%s: access field missing: %s", what, body)
	} else if strings.TrimSpace(raw) != "[]" {
		t.Errorf("%s: access = %s, want [] (not null, not omitted)", what, raw)
	}
}

// TestRoleDetailEmptyAccess: a role created without permissions returns
// "access": [], on the detail, the list with add_fields=access, and the
// role's access sub-resource.
func TestRoleDetailEmptyAccess(t *testing.T) {
	s, header := testServerSeeded(t)
	code, body := roleRequest(t, s, header, http.MethodPost, "/api/rbac/v1/roles/",
		`{"name":"empty-role-reproducer","description":"Reproduce adding permissions to an empty role","access":[]}`)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("create: status %d (body: %s)", code, body)
	}
	uuid, _ := rawField(t, body, "uuid")
	uuid = strings.Trim(uuid, `"`)

	code, body = roleRequest(t, s, header, http.MethodGet, "/api/rbac/v1/roles/"+uuid+"/", "")
	if code != http.StatusOK {
		t.Fatalf("detail: status %d (body: %s)", code, body)
	}
	requireEmptyAccess(t, "detail of an empty role", body)

	code, body = roleRequest(t, s, header, http.MethodGet, "/api/rbac/v1/roles/?name=empty-role-reproducer&add_fields=access", "")
	if code != http.StatusOK {
		t.Fatalf("list: status %d (body: %s)", code, body)
	}
	var list struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Data) != 1 {
		t.Fatalf("list decode: %v, %d roles (body: %s)", err, len(list.Data), body)
	}
	requireEmptyAccess(t, "list item with add_fields=access", string(list.Data[0]))

	code, body = roleRequest(t, s, header, http.MethodGet, "/api/rbac/v1/roles/"+uuid+"/access/", "")
	if code != http.StatusOK || !strings.Contains(body, `"data":[]`) {
		t.Errorf("access sub-resource: status %d body %s, want 200 with data []", code, body)
	}
}

// TestRoleDetailAccessAfterRemovingAll: a populated role keeps its grants
// and resource definitions in the detail; after an update that removes every
// grant, the detail returns "access": [].
func TestRoleDetailAccessAfterRemovingAll(t *testing.T) {
	s, header := testServerSeeded(t)
	code, body := roleRequest(t, s, header, http.MethodGet, "/api/rbac/v1/roles/r-a/", "")
	if code != http.StatusOK {
		t.Fatalf("detail: status %d (body: %s)", code, body)
	}
	var populated struct {
		Access []struct {
			Permission          string `json:"permission"`
			ResourceDefinitions []struct {
				AttributeFilter map[string]any `json:"attributeFilter"`
			} `json:"resourceDefinitions"`
		} `json:"access"`
	}
	if err := json.Unmarshal([]byte(body), &populated); err != nil {
		t.Fatal(err)
	}
	if len(populated.Access) != 1 || populated.Access[0].Permission != "app:*:*" ||
		len(populated.Access[0].ResourceDefinitions) != 1 ||
		populated.Access[0].ResourceDefinitions[0].AttributeFilter["key"] != "key1.id" {
		t.Fatalf("populated role access = %+v, want app:*:* with one resource definition (body: %s)", populated.Access, body)
	}

	code, body = roleRequest(t, s, header, http.MethodPut, "/api/rbac/v1/roles/r-a/",
		`{"name":"roleA","display_name":"roleA","description":"","access":[]}`)
	if code != http.StatusOK {
		t.Fatalf("update: status %d (body: %s)", code, body)
	}
	code, body = roleRequest(t, s, header, http.MethodGet, "/api/rbac/v1/roles/r-a/", "")
	if code != http.StatusOK {
		t.Fatalf("detail after update: status %d (body: %s)", code, body)
	}
	requireEmptyAccess(t, "detail after removing every grant", body)
}

// TestRoleListOmitsAccessByDefault: without add_fields=access the list keeps
// its shape (no access field), also for a role with grants.
func TestRoleListOmitsAccessByDefault(t *testing.T) {
	s, header := testServerSeeded(t)
	code, body := roleRequest(t, s, header, http.MethodGet, "/api/rbac/v1/roles/?name=roleA", "")
	if code != http.StatusOK {
		t.Fatalf("status %d (body: %s)", code, body)
	}
	if strings.Contains(body, `"access"`) {
		t.Errorf("access present without add_fields=access: %s", body)
	}
}
