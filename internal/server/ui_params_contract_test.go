package server

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// The RBAC UI's query parameters, per endpoint, taken from
// RedHatInsights/insights-rbac-ui:
//   - GET /roles/: src/v1/features/roles/Roles.tsx (Roles page),
//     add-role/BaseRoleTable.tsx, add-role/validators.tsx, EditRoleModal.tsx,
//     users/User.tsx (user detail).
//   - GET /groups/{uuid}/roles/: src/shared/data/queries/groups.ts (group
//     Roles tab, Add role availability and dialog).
//
// COST-8762 and COST-8763 happened because the OpenAPI subset was "synced"
// to what the code served by deleting parameters the UI sends, and unknown
// parameters are silently ignored. This test keeps every UI parameter either
// declared in doc/openapi.v1-subset.json (and so covered by handler tests) or
// listed in uiUnsupported with the reason. Update both lists when rbac-ui
// starts sending a new parameter.
var uiParams = map[string][]string{
	"/roles/": {
		"limit", "offset", "name", "display_name", "name_match", "system",
		"order_by", "add_fields", "scope", "username",
	},
	"/groups/{uuid}/roles/": {
		"limit", "offset", "exclude", "role_name", "role_display_name",
	},
}

// uiUnsupported: parameters the UI sends that rbac-mini ignores on purpose
// or has not implemented yet. They must not be declared in the OpenAPI subset.
var uiUnsupported = map[string]map[string]string{
	"/roles/": {
		"scope":    "always answered for the org scope; the UI sends scope=org_id",
		"username": "not implemented: the user-detail page's role list (users/User.tsx) is not filtered to the user's roles",
	},
}

func declaredGetParams(t *testing.T, spec map[string]any, path string) map[string]bool {
	t.Helper()
	paths := spec["paths"].(map[string]any)
	item, ok := paths[path].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI subset has no path %s", path)
	}
	components := spec["components"].(map[string]any)["parameters"].(map[string]any)
	var raw []any
	if p, ok := item["parameters"].([]any); ok {
		raw = append(raw, p...)
	}
	raw = append(raw, item["get"].(map[string]any)["parameters"].([]any)...)
	declared := map[string]bool{}
	for _, p := range raw {
		param := p.(map[string]any)
		if ref, ok := param["$ref"].(string); ok {
			param = components[ref[strings.LastIndex(ref, "/")+1:]].(map[string]any)
		}
		if param["in"] == "query" {
			declared[param["name"].(string)] = true
		}
	}
	return declared
}

func TestOpenAPIDeclaresUIQueryParams(t *testing.T) {
	raw, err := os.ReadFile("../../doc/openapi.v1-subset.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(uiParams))
	for p := range uiParams {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		declared := declaredGetParams(t, spec, path)
		for _, name := range uiParams[path] {
			reason, unsupported := uiUnsupported[path][name]
			switch {
			case unsupported && declared[name]:
				t.Errorf("GET %s: %q is declared in the OpenAPI subset but listed as unsupported (%s)", path, name, reason)
			case !unsupported && !declared[name]:
				t.Errorf("GET %s: the RBAC UI sends %q, but the OpenAPI subset does not declare it; "+
					"implement and declare it, or list it in uiUnsupported with the reason", path, name)
			}
		}
	}
}
