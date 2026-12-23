package role

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"rbac-go/internal/access"
	"rbac-go/internal/store"
)

// Role mirrors the v1 API role shape.
type Role struct {
	UUID        string `json:"uuid"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description,omitempty"`
	System      bool   `json:"system"`
	Created     string `json:"created"`
	Modified    string `json:"modified"`
	// Access is nil when not computed (omitted) and an empty slice for a role
	// without grants, which serializes as "access": [] (COST-8767: the role
	// detail must always carry the array; rbac-ui maps over it).
	Access *[]access.Entry `json:"access,omitempty"`
	// List-only fields (upstream LIST_ROLE_FIELDS + add_fields). Pointers so
	// endpoints that do not compute them omit them instead of reporting 0.
	PolicyCount   *int        `json:"policyCount,omitempty"`
	AccessCount   *int        `json:"accessCount,omitempty"`
	GroupsIn      *[]GroupRef `json:"groups_in,omitempty"`
	GroupsInCount *int        `json:"groups_in_count,omitempty"`
}

// GroupRef is one entry of groups_in (upstream: name, uuid, description).
type GroupRef struct {
	Name        string  `json:"name"`
	UUID        string  `json:"uuid"`
	Description *string `json:"description"`
}

// PrincipalScope restricts the role list to one user's effective roles
// (upstream username= / scope=principal): the roles of the groups the
// principal is a member of, the platform-default group, and for org admins
// the admin-default group, as access.Query computes access.
type PrincipalScope struct {
	PrincipalID int64
	OrgAdmin    bool
}

// LookupUser finds an active user principal of orgID by username (stored
// lower-case). found is false for an unknown or inactive user.
func LookupUser(db *store.DB, orgID, username string) (id int64, orgAdmin, found bool, err error) {
	var admin int
	err = db.QueryRow(`SELECT pr.id, pr.is_org_admin FROM principals pr
		JOIN tenants t ON t.id = pr.tenant_id
		WHERE t.org_id = ? AND pr.username = ? AND pr.type = 'user' AND pr.is_active = 1`,
		orgID, strings.ToLower(username)).Scan(&id, &admin)
	if err == sql.ErrNoRows {
		return 0, false, false, nil
	}
	if err != nil {
		return 0, false, false, err
	}
	return id, admin != 0, true, nil
}

// principalGroups is the group condition (alias g) for a principal's
// effective groups. Placeholders: principal ID, org ID, org ID, and one more
// org ID when orgAdmin.
func principalGroups(orgAdmin bool) string {
	cond := `(g.id IN (SELECT gp.group_id FROM group_principals gp WHERE gp.principal_id = ?)
			AND g.tenant_id = (SELECT id FROM tenants WHERE org_id = ?))
		OR (g.platform_default = 1 AND g.admin_default = 0 AND g.tenant_id IN (
			(SELECT id FROM tenants WHERE org_id = ?), (SELECT id FROM tenants WHERE tenant_name = 'public')))`
	if orgAdmin {
		cond += `
		OR (g.admin_default = 1 AND g.tenant_id IN (
			(SELECT id FROM tenants WHERE org_id = ?), (SELECT id FROM tenants WHERE tenant_name = 'public')))`
	}
	return cond
}

func principalGroupArgs(orgID string, p *PrincipalScope) []any {
	args := []any{p.PrincipalID, orgID, orgID}
	if p.OrgAdmin {
		args = append(args, orgID)
	}
	return args
}

// ListFields selects the optional role list fields (upstream add_fields:
// groups_in_count, groups_in, access).
type ListFields struct {
	GroupsIn      bool
	GroupsInCount bool
	Access        bool
	// OrgAdmin adds the admin-default groups to groups_in, as upstream
	// obtain_groups_in does for org admins.
	OrgAdmin bool
}

// AccessIn is one access grant in a create/update payload.
type AccessIn struct {
	Permission          string                      `json:"permission"`
	ResourceDefinitions []access.ResourceDefinition `json:"resourceDefinitions"`
}

// ErrAppNotAllowed mirrors "Custom roles cannot be created for {app}".
type ErrAppNotAllowed struct{ App string }

func (e ErrAppNotAllowed) Error() string {
	return fmt.Sprintf("Custom roles cannot be created for %s", e.App)
}

// ErrUnknownPermission mirrors "Permission does not exist: {perm}".
type ErrUnknownPermission struct{ Permission string }

func (e ErrUnknownPermission) Error() string {
	return fmt.Sprintf("Permission does not exist: %s", e.Permission)
}

// splitPermission parses app:resource:verb.
func splitPermission(p string) (app, res, verb string, err error) {
	parts := strings.Split(p, ":")
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("invalid permission %q", p)
	}
	return parts[0], parts[1], parts[2], nil
}

// Create validates (allow-list + permission existence, like validate_role)
// and stores the role with its access grants and resource definitions.
func Create(db *store.DB, orgID, name, displayName, description string, grants []AccessIn, allowList []string) (Role, error) {
	if name == "" {
		return Role{}, fmt.Errorf("name is required")
	}
	allowed := map[string]bool{}
	for _, a := range allowList {
		allowed[a] = true
	}
	type grant struct {
		permID int64
		rds    []access.ResourceDefinition
	}
	var resolved []grant
	for _, g := range grants {
		app, res, verb, err := splitPermission(g.Permission)
		if err != nil {
			return Role{}, &ErrUnknownPermission{Permission: g.Permission}
		}
		if !allowed[app] {
			return Role{}, &ErrAppNotAllowed{App: app}
		}
		var permID int64
		err = db.QueryRow(`SELECT p.id FROM permissions p
			JOIN tenants t ON t.id = p.tenant_id
			WHERE p.application=? AND p.resource_type=? AND p.verb=?
			AND (t.org_id=? OR t.tenant_name='public')`,
			app, res, verb, orgID).Scan(&permID)
		if err != nil {
			return Role{}, &ErrUnknownPermission{Permission: g.Permission}
		}
		resolved = append(resolved, grant{permID: permID, rds: g.ResourceDefinitions})
	}

	tx, err := db.Begin()
	if err != nil {
		return Role{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if displayName == "" {
		displayName = name
	}
	uuid := store.NewUUID()
	var tenantID int64
	if err := tx.QueryRow(`SELECT id FROM tenants WHERE org_id=?`, orgID).Scan(&tenantID); err != nil {
		return Role{}, err
	}
	now := store.Now()
	if _, err := tx.Exec(`INSERT INTO roles(uuid, name, display_name, description, created, modified, tenant_id)
		VALUES(?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name, tenant_id) DO NOTHING`,
		uuid, name, displayName, description, now, now, tenantID); err != nil {
		return Role{}, err
	}
	var roleID int64
	if err := tx.QueryRow(`SELECT id FROM roles WHERE uuid=?`, uuid).Scan(&roleID); err != nil {
		// Name collision: role already exists for this tenant.
		return Role{}, fmt.Errorf("role %q already exists", name)
	}
	for _, g := range resolved {
		var accessID int64
		if err := tx.QueryRow(`SELECT id FROM access WHERE role_id=? AND permission_id=?`,
			roleID, g.permID).Scan(&accessID); err != nil {
			if _, err := tx.Exec(`INSERT INTO access(role_id, permission_id, tenant_id)
				VALUES(?,?,?) ON CONFLICT DO NOTHING`, roleID, g.permID, tenantID); err != nil {
				return Role{}, err
			}
			// No RETURNING (not portable): re-select. LastInsertId is
			// unsupported on Postgres.
			if err := tx.QueryRow(`SELECT id FROM access WHERE role_id=? AND permission_id=?`,
				roleID, g.permID).Scan(&accessID); err != nil {
				return Role{}, err
			}
		}
		for _, rd := range g.rds {
			raw, err := json.Marshal(rd.AttributeFilter)
			if err != nil {
				return Role{}, err
			}
			if _, err := tx.Exec(`INSERT INTO resource_definitions(access_id, attribute_filter, tenant_id)
				VALUES(?,?,?)`, accessID, string(raw), tenantID); err != nil {
				return Role{}, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return Role{}, err
	}
	return Role{UUID: uuid, Name: name, DisplayName: displayName, Description: description}, nil
}

// PolicyCountExpr counts the policies holding role r that belong to the
// requesting org or to the public tenant (platform and admin defaults). Other
// orgs' policies on a shared public role are not counted: their assignments
// must not leak across tenants. It takes one placeholder, the org ID.
const PolicyCountExpr = `(SELECT COUNT(DISTINCT prl.policy_id) FROM policy_roles prl
	JOIN policies pol ON pol.id = prl.policy_id
	JOIN tenants pt ON pt.id = pol.tenant_id
	WHERE prl.role_id = r.id AND (pt.org_id = ? OR pt.tenant_name = 'public'))`

// List returns tenant (+public platform) roles ordered by name.
// Filter mirrors the v1 role list parameters the UI uses (Django RoleFilter).
// NameMatch empty or "partial" is a case-insensitive contains, "exact" is a
// case-insensitive equality; it applies to both name and display_name.
type Filter struct {
	Name        string
	DisplayName string
	NameMatch   string
	System      *bool
	// OrderBy is "name" (default), "display_name" or "policyCount".
	OrderBy string
	Desc    bool
	// Fields selects the optional fields (add_fields).
	Fields ListFields
	// Principal, when set, lists only that principal's effective roles and
	// computes groups_in for that principal.
	Principal *PrincipalScope
}

func List(db *store.DB, orgID string, f Filter, limit, offset int) (items []Role, total int, err error) {
	where := ` (t.org_id = ? OR t.tenant_name = 'public')`
	args := []any{orgID}
	match := func(column, value string) {
		if f.NameMatch == "exact" {
			where += ` AND LOWER(` + column + `) = ?`
			args = append(args, strings.ToLower(value))
		} else {
			where += ` AND LOWER(` + column + `) LIKE ?` + store.LikeEscape
			args = append(args, store.ContainsPattern(strings.ToLower(value)))
		}
	}
	if f.Name != "" {
		match("r.name", f.Name)
	}
	if f.DisplayName != "" {
		match("r.display_name", f.DisplayName)
	}
	if f.System != nil {
		where += ` AND r.system = ?`
		if *f.System {
			args = append(args, 1)
		} else {
			args = append(args, 0)
		}
	}
	if f.Principal != nil {
		where += ` AND EXISTS (SELECT 1 FROM policy_roles prl
			JOIN policies pol ON pol.id = prl.policy_id
			JOIN groups g ON g.id = pol.group_id
			WHERE prl.role_id = r.id AND (` + principalGroups(f.Principal.OrgAdmin) + `))`
		args = append(args, principalGroupArgs(orgID, f.Principal)...)
	}
	order := "LOWER(r.name)"
	switch f.OrderBy {
	case "", "name":
	case "display_name":
		order = "LOWER(r.display_name)"
	case "modified":
		order = "r.modified"
	case "policyCount":
		order = PolicyCountExpr
	default:
		return nil, 0, fmt.Errorf("invalid order_by")
	}
	if f.Desc {
		order += " DESC"
	}
	// uuid breaks ties (equal display names or modified times) so pages do not
	// skip or repeat roles, as in the group roles list.
	order += ", r.uuid"
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM roles r
		JOIN tenants t ON t.id = r.tenant_id WHERE`+where, args...).Scan(&count); err != nil {
		return nil, 0, err
	}
	// policyCount and accessCount are on every listed role, as upstream
	// (LIST_ROLE_FIELDS; policyCount = distinct policies, accessCount = access rows).
	q := `SELECT r.uuid, r.name, r.display_name, COALESCE(r.description,''), r.system,
		COALESCE(r.created,''), COALESCE(r.modified,''),
		` + PolicyCountExpr + `,
		(SELECT COUNT(*) FROM access a WHERE a.role_id = r.id)
		FROM roles r JOIN tenants t ON t.id = r.tenant_id
		WHERE` + where + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	// Placeholders in text order: the select list's org ID, the WHERE
	// arguments, the ORDER BY org ID (policyCount only), limit and offset.
	listArgs := append([]any{orgID}, args...)
	if f.OrderBy == "policyCount" {
		listArgs = append(listArgs, orgID)
	}
	listArgs = append(listArgs, limit, offset)
	if items, err = scanList(db, q, listArgs); err != nil {
		return nil, 0, err
	}
	// Optional fields run after the list rows are closed: a single-connection
	// pool (SQLite) cannot serve a second query while rows are open.
	for i := range items {
		if f.Fields.GroupsIn || f.Fields.GroupsInCount {
			groups, err := groupsIn(db, orgID, items[i].UUID, f.Fields.OrgAdmin, f.Principal)
			if err != nil {
				return nil, 0, err
			}
			if f.Fields.GroupsIn {
				items[i].GroupsIn = &groups
			}
			if f.Fields.GroupsInCount {
				n := len(groups)
				items[i].GroupsInCount = &n
			}
		}
		if f.Fields.Access {
			entries, err := loadAccess(db, items[i].UUID)
			if err != nil {
				return nil, 0, err
			}
			items[i].Access = &entries
		}
	}
	return items, count, nil
}

func scanList(db *store.DB, q string, args []any) ([]Role, error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []Role{}
	for rows.Next() {
		var r Role
		var system, policyCount, accessCount int
		var desc string
		if err := rows.Scan(&r.UUID, &r.Name, &r.DisplayName, &desc, &system, &r.Created, &r.Modified,
			&policyCount, &accessCount); err != nil {
			return nil, err
		}
		if desc != "" {
			r.Description = desc
		}
		r.System = system != 0
		r.PolicyCount = &policyCount
		r.AccessCount = &accessCount
		items = append(items, r)
	}
	return items, rows.Err()
}

// Get returns a role with its access grants, tenant- or public-scoped.
func Get(db *store.DB, orgID, uuid string) (Role, error) {
	var r Role
	var system int
	var tenantID int64
	err := db.QueryRow(`SELECT r.uuid, r.name, r.display_name,
			COALESCE(r.description,''), r.system, COALESCE(r.created,''), COALESCE(r.modified,''), r.tenant_id
		FROM roles r JOIN tenants t ON t.id = r.tenant_id
		WHERE r.uuid = ? AND (t.org_id = ? OR t.tenant_name = 'public')`,
		uuid, orgID).Scan(&r.UUID, &r.Name, &r.DisplayName, &r.Description, &system,
		&r.Created, &r.Modified, &tenantID)
	if err != nil {
		return Role{}, err
	}
	r.System = system != 0
	entries, err := loadAccess(db, uuid)
	if err != nil {
		return Role{}, err
	}
	r.Access = &entries
	return r, nil
}

// loadAccess returns a role's access grants grouped by permission.
func loadAccess(db *store.DB, roleUUID string) ([]access.Entry, error) {
	rows, err := db.Query(`SELECT DISTINCT p.permission, rd.attribute_filter
		FROM access a
		JOIN permissions p ON p.id = a.permission_id
		LEFT JOIN resource_definitions rd ON rd.access_id = a.id
		WHERE a.role_id = (SELECT id FROM roles WHERE uuid = ?)
		ORDER BY p.permission`, roleUUID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	byPerm := map[string]*access.Entry{}
	var order []string
	for rows.Next() {
		var perm string
		var s sql.NullString
		if err := rows.Scan(&perm, &s); err != nil {
			return nil, err
		}
		e, ok := byPerm[perm]
		if !ok {
			e = &access.Entry{Permission: perm, ResourceDefinitions: []access.ResourceDefinition{}}
			byPerm[perm] = e
			order = append(order, perm)
		}
		if s.Valid && s.String != "" && s.String != "{}" {
			var af map[string]any
			if err := json.Unmarshal([]byte(s.String), &af); err != nil {
				return nil, err
			}
			e.ResourceDefinitions = append(e.ResourceDefinitions, access.ResourceDefinition{AttributeFilter: af})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	entries := []access.Entry{}
	for _, perm := range order {
		entries = append(entries, *byPerm[perm])
	}
	return entries, nil
}

// groupsIn mirrors upstream obtain_groups_in. For the org scope: the org's
// groups holding the role through a policy, the public platform-default
// group, and for org admins the public admin-default group. With a
// principal: that principal's effective groups (principalGroups) holding the
// role, with the principal's own org-admin flag.
func groupsIn(db *store.DB, orgID, roleUUID string, orgAdmin bool, principal *PrincipalScope) ([]GroupRef, error) {
	cond := `g.tenant_id = (SELECT id FROM tenants WHERE org_id = ?)
			OR (g.platform_default = 1 AND g.admin_default = 0
				AND g.tenant_id = (SELECT id FROM tenants WHERE tenant_name = 'public'))`
	condArgs := []any{orgID}
	if orgAdmin {
		cond += ` OR (g.admin_default = 1 AND g.tenant_id = (SELECT id FROM tenants WHERE tenant_name = 'public'))`
	}
	if principal != nil {
		cond = principalGroups(principal.OrgAdmin)
		condArgs = principalGroupArgs(orgID, principal)
	}
	// EXISTS instead of SELECT DISTINCT: Postgres rejects DISTINCT with an
	// ORDER BY expression (LOWER) that is not in the select list.
	rows, err := db.Query(`SELECT g.name, g.uuid, COALESCE(g.description,'')
		FROM groups g
		WHERE EXISTS (SELECT 1 FROM policies pol
				JOIN policy_roles prl ON prl.policy_id = pol.id
				JOIN roles r ON r.id = prl.role_id
				WHERE pol.group_id = g.id AND r.uuid = ?)
		AND (`+cond+`)
		ORDER BY LOWER(g.name)`, append([]any{roleUUID}, condArgs...)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	groups := []GroupRef{}
	for rows.Next() {
		var g GroupRef
		var desc string
		if err := rows.Scan(&g.Name, &g.UUID, &desc); err != nil {
			return nil, err
		}
		if desc != "" {
			g.Description = &desc
		}
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

// ErrSystemProtected is returned for writes to system roles.
type ErrSystemProtected struct{ Name string }

func (e ErrSystemProtected) Error() string { return "System roles cannot be modified" }

// resolveGrants validates permissions (allow-list + existence) like validate_role.
func resolveGrants(db *store.DB, orgID string, grants []AccessIn, allowList []string) ([]struct {
	permID int64
	rds    []access.ResourceDefinition
}, error) {
	allowed := map[string]bool{}
	for _, a := range allowList {
		allowed[a] = true
	}
	var resolved []struct {
		permID int64
		rds    []access.ResourceDefinition
	}
	for _, g := range grants {
		app, res, verb, err := splitPermission(g.Permission)
		if err != nil {
			return nil, &ErrUnknownPermission{Permission: g.Permission}
		}
		if !allowed[app] {
			return nil, &ErrAppNotAllowed{App: app}
		}
		var permID int64
		err = db.QueryRow(`SELECT p.id FROM permissions p
			JOIN tenants t ON t.id = p.tenant_id
			WHERE p.application=? AND p.resource_type=? AND p.verb=?
			AND (t.org_id=? OR t.tenant_name='public')`,
			app, res, verb, orgID).Scan(&permID)
		if err != nil {
			return nil, &ErrUnknownPermission{Permission: g.Permission}
		}
		resolved = append(resolved, struct {
			permID int64
			rds    []access.ResourceDefinition
		}{permID: permID, rds: g.ResourceDefinitions})
	}
	return resolved, nil
}

func replaceAccess(tx *store.Tx, tenantID, roleID int64, resolved []struct {
	permID int64
	rds    []access.ResourceDefinition
}) error {
	if _, err := tx.Exec(`DELETE FROM resource_definitions WHERE access_id IN
		(SELECT id FROM access WHERE role_id=?)`, roleID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM access WHERE role_id=?`, roleID); err != nil {
		return err
	}
	for _, g := range resolved {
		var accessID int64
		if err := tx.QueryRow(`SELECT id FROM access WHERE role_id=? AND permission_id=?`,
			roleID, g.permID).Scan(&accessID); err != nil {
			if _, err := tx.Exec(`INSERT INTO access(role_id, permission_id, tenant_id)
				VALUES(?,?,?) ON CONFLICT DO NOTHING`, roleID, g.permID, tenantID); err != nil {
				return err
			}
			if err := tx.QueryRow(`SELECT id FROM access WHERE role_id=? AND permission_id=?`,
				roleID, g.permID).Scan(&accessID); err != nil {
				return err
			}
		}
		for _, rd := range g.rds {
			raw, err := json.Marshal(rd.AttributeFilter)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO resource_definitions(access_id, attribute_filter, tenant_id)
				VALUES(?,?,?)`, accessID, string(raw), tenantID); err != nil {
				return err
			}
		}
	}
	return nil
}

// Update replaces name/description/display_name and access grants (PUT).
func Update(db *store.DB, orgID, uuid, name, displayName, description string, grants []AccessIn, allowList []string) (Role, error) {
	resolved, err := resolveGrants(db, orgID, grants, allowList)
	if err != nil {
		return Role{}, err
	}
	tx, err := db.Begin()
	if err != nil {
		return Role{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var roleID, tenantID int64
	var system int
	var currentName string
	err = tx.QueryRow(`SELECT r.id, r.tenant_id, r.system, r.name FROM roles r
		JOIN tenants t ON t.id = r.tenant_id
		WHERE r.uuid=? AND (t.org_id=? OR t.tenant_name='public')`, uuid, orgID).Scan(&roleID, &tenantID, &system, &currentName)
	if err != nil {
		return Role{}, err
	}
	if system != 0 {
		return Role{}, ErrSystemProtected{Name: currentName}
	}
	if displayName == "" {
		displayName = name
	}
	if _, err := tx.Exec(`UPDATE roles SET name=?, display_name=?, description=?, modified=? WHERE id=?`,
		name, displayName, description, store.Now(), roleID); err != nil {
		return Role{}, err
	}
	if err := replaceAccess(tx, tenantID, roleID, resolved); err != nil {
		return Role{}, err
	}
	if err := tx.Commit(); err != nil {
		return Role{}, err
	}
	return Get(db, orgID, uuid)
}

// Patch applies name/display_name/description changes only.
func Patch(db *store.DB, orgID, uuid string, fields map[string]string) (Role, error) {
	tx, err := db.Begin()
	if err != nil {
		return Role{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var roleID int64
	var system int
	var name string
	err = tx.QueryRow(`SELECT r.id, r.system, r.name FROM roles r
		JOIN tenants t ON t.id = r.tenant_id
		WHERE r.uuid=? AND (t.org_id=? OR t.tenant_name='public')`, uuid, orgID).Scan(&roleID, &system, &name)
	if err != nil {
		return Role{}, err
	}
	if system != 0 {
		return Role{}, ErrSystemProtected{Name: name}
	}
	cols := map[string]string{"name": "name", "display_name": "display_name", "description": "description"}
	for k, v := range fields {
		col, ok := cols[k]
		if !ok {
			return Role{}, fmt.Errorf("field '%s' is not supported. Please use one or more of: [name display_name description]", k)
		}
		if _, err := tx.Exec(fmt.Sprintf("UPDATE roles SET %s=? WHERE id=?", col), v, roleID); err != nil {
			return Role{}, err
		}
	}
	if _, err := tx.Exec(`UPDATE roles SET modified=? WHERE id=?`, store.Now(), roleID); err != nil {
		return Role{}, err
	}
	if err := tx.Commit(); err != nil {
		return Role{}, err
	}
	return Get(db, orgID, uuid)
}

// Delete removes a tenant role (cascades detach policies).
func Delete(db *store.DB, orgID, uuid string) error {
	var roleID int64
	var system int
	var name string
	err := db.QueryRow(`SELECT r.id, r.system, r.name FROM roles r
		JOIN tenants t ON t.id = r.tenant_id
		WHERE r.uuid=? AND (t.org_id=? OR t.tenant_name='public')`, uuid, orgID).Scan(&roleID, &system, &name)
	if err != nil {
		return err
	}
	if system != 0 {
		return ErrSystemProtected{Name: name}
	}
	_, err = db.Exec(`DELETE FROM roles WHERE id=?`, roleID)
	return err
}
