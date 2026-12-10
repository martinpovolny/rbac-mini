package access

import (
	"database/sql"
	"encoding/json"
	"strings"

	"rbac-go/internal/identity"
	"rbac-go/internal/store"
)

// ResourceDefinition mirrors the v1 API shape:
// {"attributeFilter": {"key": ..., "operation": "equal|in", "value": ...}}.
type ResourceDefinition struct {
	AttributeFilter map[string]any `json:"attributeFilter"`
}

// Entry is one row of the GET /access/ data array.
type Entry struct {
	Permission          string               `json:"permission"`
	ResourceDefinitions []ResourceDefinition `json:"resourceDefinitions"`
	// Unconditional is true when at least one role grants this permission
	// without resource definitions. Query merges every row of a permission
	// into one entry, so a scoped grant from another role makes
	// ResourceDefinitions non-empty even though the permission is also held
	// unscoped; callers that only need "is it held unconditionally" (the
	// RBAC-on-RBAC check) read this instead. Not part of the API response.
	Unconditional bool `json:"-"`
}

// Query returns the access list for username in orgID filtered to the given
// applications (exact match; empty means all applications). Unknown principal
// or tenant yields an empty list and no error (koku maps [] to deny).
// Inactive principals (is_active=0) also yield an empty list so a stale JWT
// cannot keep grants after Keycloak marks the user disabled.
//
// Group scope mirrors Django's querysets: the principal's own tenant groups
// plus platform_default groups of the tenant AND the public tenant (the
// "Default access" group that carries baseViewer/IAM-read grants on-prem).
//
// Portable SQL only: no DISTINCT ON, no JSON operators, ? placeholders
// (rebind to $n for Postgres at the call site). attribute_filter is selected
// as text and decoded in Go.
func Query(db *store.DB, orgID, username string, applications []string, isOrgAdmin bool) ([]Entry, error) {
	return query(db, identity.User{OrgID: orgID, Username: username, Admin: isOrgAdmin}, applications)
}

// QueryReporting resolves a machine through the tenant-scoped Keycloak binding.
// Legacy username lookup cannot see registered reporting principals.
func QueryReporting(db *store.DB, user identity.User, applications []string) ([]Entry, error) {
	if !user.HasReportingBinding() || user.Issuer == "" || user.Subject == "" || user.ClientID == "" {
		return []Entry{}, nil
	}
	return query(db, user, applications)
}

func query(db *store.DB, user identity.User, applications []string) ([]Entry, error) {
	placeholders := ""
	if len(applications) > 0 {
		placeholders = " AND p.application IN (" + strings.Repeat("?,", len(applications)-1) + "?)"
	}
	groupCondition := `
		OR (g.platform_default = 1 AND g.admin_default = 0 AND g.tenant_id IN (
			t.id, (SELECT id FROM tenants WHERE tenant_name = 'public')))`
	principalCondition := `pr.username = ? AND NOT EXISTS (
		SELECT 1 FROM reporting_accounts ra WHERE ra.principal_id = pr.id)`
	args := []any{user.OrgID, strings.ToLower(user.Username)}
	if user.HasReportingBinding() {
		groupCondition = ""
		principalCondition = `pr.type = 'service-account' AND g.admin_default = 0
			AND g.platform_default = 0 AND r.system = 1 AND r.name = 'Sources administrator'
			AND r.tenant_id = (SELECT id FROM tenants WHERE tenant_name = 'public')
			AND p.permission = 'sources:*:*'
			AND NOT EXISTS (SELECT 1 FROM policies grouped_policy
				JOIN policy_roles grouped_role ON grouped_role.policy_id = grouped_policy.id
				WHERE grouped_policy.group_id = g.id AND grouped_role.role_id <> r.id)
			AND EXISTS (SELECT 1 FROM reporting_accounts ra
				WHERE ra.principal_id = pr.id AND ra.tenant_id = t.id
				AND ra.issuer = ? AND ra.subject = ? AND ra.active_client_id = ?)`
		args = []any{user.OrgID, user.Issuer, user.Subject, user.ClientID}
	} else if user.Admin {
		groupCondition += ` OR (g.admin_default = 1 AND g.tenant_id IN (
			t.id, (SELECT id FROM tenants WHERE tenant_name = 'public')))`
	}
	q := `
SELECT DISTINCT p.permission, rd.attribute_filter
FROM tenants t
JOIN principals pr ON pr.tenant_id = t.id
LEFT JOIN group_principals gp ON gp.principal_id = pr.id
JOIN groups g ON (
	g.id = gp.group_id AND g.tenant_id = t.id` + groupCondition + `
)
JOIN policies pol ON pol.group_id = g.id
JOIN policy_roles prl ON prl.policy_id = pol.id
JOIN roles r ON r.id = prl.role_id
JOIN access a ON a.role_id = r.id
JOIN permissions p ON p.id = a.permission_id
LEFT JOIN resource_definitions rd ON rd.access_id = a.id
WHERE t.org_id = ? AND pr.is_active = 1 AND ` + principalCondition + placeholders + `
ORDER BY p.permission`
	for _, app := range applications {
		args = append(args, app)
	}
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	byPerm := map[string]*Entry{}
	order := []string{}
	for rows.Next() {
		var perm string
		var raw sql.NullString
		if err := rows.Scan(&perm, &raw); err != nil {
			return nil, err
		}
		e, ok := byPerm[perm]
		if !ok {
			e = &Entry{Permission: perm, ResourceDefinitions: []ResourceDefinition{}}
			byPerm[perm] = e
			order = append(order, perm)
		}
		if !raw.Valid || raw.String == "" || raw.String == "{}" {
			e.Unconditional = true
		}
		if raw.Valid && raw.String != "" && raw.String != "{}" {
			var af map[string]any
			if err := json.Unmarshal([]byte(raw.String), &af); err != nil {
				return nil, err
			}
			e.ResourceDefinitions = append(e.ResourceDefinitions, ResourceDefinition{AttributeFilter: af})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(order))
	for _, perm := range order {
		out = append(out, *byPerm[perm])
	}
	return out, nil
}
