package group

import (
	"database/sql"
	"fmt"
	"strings"

	"rbac-go/internal/principal"
	"rbac-go/internal/role"
	"rbac-go/internal/store"
)

// Group mirrors the v1 group list item (GroupOut).
type Group struct {
	UUID            string `json:"uuid"`
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	PrincipalCount  int    `json:"principalCount"`
	RoleCount       int    `json:"roleCount"`
	PlatformDefault bool   `json:"platform_default"`
	AdminDefault    bool   `json:"admin_default"`
	System          bool   `json:"system"`
	Created         string `json:"created"`
	Modified        string `json:"modified"`
}

// Filter mirrors the v1 group list query parameters the on-prem UI uses
// (Django GroupFilter). NameMatch empty or "partial" is a case-insensitive
// contains, "exact" is a case-insensitive equality.
type Filter struct {
	IncludeDefaults bool
	Name            string
	NameMatch       string
	ServiceAccount  string
	PlatformDefault *bool
	AdminDefault    *bool
	System          *bool
	// OrderBy is "name" (default), "modified", "principalCount" or "policyCount".
	OrderBy string
	Desc    bool
}

// List returns tenant groups ordered by name. Like Django's
// _filter_default_groups, platform_default/admin_default groups are excluded
// unless explicitly requested. An explicit boolean filter takes over that
// exclusion, so ?platform_default=true returns the default group itself.
func List(db *store.DB, orgID string, f Filter, limit, offset int) (items []Group, total int, err error) {
	where := `g.tenant_id = (SELECT id FROM tenants WHERE org_id = ?)`
	args := []any{orgID}
	// Exclude each default class unless that class is what was asked for. A
	// system filter already speaks about the defaults, so it disables both.
	if !f.IncludeDefaults && f.System == nil {
		if f.PlatformDefault == nil {
			where += ` AND g.platform_default = 0`
		}
		if f.AdminDefault == nil {
			where += ` AND g.admin_default = 0`
		}
	}
	boolInt := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	if f.PlatformDefault != nil {
		where += ` AND g.platform_default = ?`
		args = append(args, boolInt(*f.PlatformDefault))
	}
	if f.AdminDefault != nil {
		where += ` AND g.admin_default = ?`
		args = append(args, boolInt(*f.AdminDefault))
	}
	if f.System != nil {
		where += ` AND g.system = ?`
		args = append(args, boolInt(*f.System))
	}
	if f.Name != "" {
		if f.NameMatch == "exact" {
			where += ` AND LOWER(g.name) = ?`
			args = append(args, strings.ToLower(f.Name))
		} else {
			where += ` AND LOWER(g.name) LIKE ?`
			args = append(args, "%"+strings.ToLower(f.Name)+"%")
		}
	}
	if f.ServiceAccount != "" {
		where += ` AND EXISTS (
			SELECT 1 FROM group_principals gp JOIN principals p ON p.id = gp.principal_id
			WHERE gp.group_id = g.id AND p.tenant_id = g.tenant_id
				AND p.type = 'service-account' AND p.username = ?)`
		args = append(args, strings.ToLower(f.ServiceAccount))
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM groups g WHERE `+where, args...).Scan(&count); err != nil {
		return nil, 0, err
	}
	order := "LOWER(g.name)"
	switch f.OrderBy {
	case "", "name":
	case "modified":
		order = "g.modified"
	case "principalCount":
		order = `(SELECT COUNT(*) FROM group_principals WHERE group_id = g.id)`
	case "policyCount":
		order = `(SELECT COUNT(*) FROM policies pol WHERE pol.group_id = g.id)`
	}
	if f.Desc {
		order += " DESC"
	}
	q := `SELECT g.uuid, g.name, COALESCE(g.description,''),
		(SELECT COUNT(*) FROM group_principals WHERE group_id = g.id),
		(SELECT COUNT(DISTINCT r.id) FROM policies pol
			JOIN policy_roles pr ON pr.policy_id = pol.id
			JOIN roles r ON r.id = pr.role_id
			WHERE pol.group_id = g.id),
		g.platform_default, g.admin_default, g.system, COALESCE(g.created,''), COALESCE(g.modified,'')
		FROM groups g WHERE ` + where + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	items = []Group{}
	for rows.Next() {
		var g Group
		var desc string
		var pd, ad, sys int
		if err := rows.Scan(&g.UUID, &g.Name, &desc, &g.PrincipalCount, &g.RoleCount,
			&pd, &ad, &sys, &g.Created, &g.Modified); err != nil {
			return nil, 0, err
		}
		g.Description = desc
		g.PlatformDefault = pd != 0
		g.AdminDefault = ad != 0
		g.System = sys != 0
		items = append(items, g)
	}
	return items, count, rows.Err()
}

// ErrUnknownRole is returned for role UUIDs that do not exist.
type ErrUnknownRole struct{ UUID string }

func (e ErrUnknownRole) Error() string {
	return "role " + e.UUID + " not found"
}

// resolveRoleIDs maps role UUIDs (tenant or public) to ids.
func resolveRoleIDs(db *store.DB, orgID string, uuids []string) ([]int64, error) {
	ids := make([]int64, 0, len(uuids))
	for _, uuid := range uuids {
		var id int64
		err := db.QueryRow(`SELECT r.id FROM roles r
			JOIN tenants t ON t.id = r.tenant_id
			WHERE r.uuid = ? AND (t.org_id = ? OR t.tenant_name = 'public')`,
			uuid, orgID).Scan(&id)
		if err == sql.ErrNoRows {
			return nil, ErrUnknownRole{UUID: uuid}
		}
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func ensureGroupPolicy(tx *store.Tx, groupID, tenantID int64, groupName string) (int64, error) {
	var policyID int64
	err := tx.QueryRow(`SELECT id FROM policies WHERE group_id = ? LIMIT 1`, groupID).Scan(&policyID)
	if err == nil {
		return policyID, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO policies(uuid, name, group_id, tenant_id)
		VALUES(?, ?, ?, ?) ON CONFLICT(name, tenant_id) DO NOTHING`,
		store.NewUUID(), groupName+" policy", groupID, tenantID); err != nil {
		return 0, err
	}
	err = tx.QueryRow(`SELECT id FROM policies WHERE group_id = ? LIMIT 1`, groupID).Scan(&policyID)
	return policyID, err
}

// AssignRoles grants roles to a group via its policy. The roles of a system
// group (the reporting bootstrap group) are managed by bootstrap and are
// read-only here: they apply to every reporting client.
func AssignRoles(db *store.DB, orgID, groupUUID string, roleUUIDs []string) error {
	var groupID, tenantID int64
	var pd, ad, sys int
	if err := db.QueryRow(`SELECT g.id, g.tenant_id, g.platform_default, g.admin_default, g.system FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, groupUUID, orgID).Scan(&groupID, &tenantID, &pd, &ad, &sys); err != nil {
		return err
	}
	if pd != 0 {
		return fmt.Errorf("default access cannot be modified")
	}
	if ad != 0 {
		return fmt.Errorf("default admin access cannot be modified")
	}
	if sys != 0 {
		return ErrProtected{Action: "ADD ROLES", Kind: "system"}
	}
	roleIDs, err := resolveRoleIDs(db, orgID, roleUUIDs)
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	policyID, err := ensureGroupPolicy(tx, groupID, tenantID, groupNameOf(tx, groupID))
	if err != nil {
		return err
	}
	for _, roleID := range roleIDs {
		if _, err := tx.Exec(`INSERT INTO policy_roles(policy_id, role_id)
			VALUES(?, ?) ON CONFLICT(policy_id, role_id) DO NOTHING`, policyID, roleID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func groupNameOf(tx *store.Tx, groupID int64) string {
	var name string
	_ = tx.QueryRow(`SELECT name FROM groups WHERE id = ?`, groupID).Scan(&name)
	return name
}

// RemoveRoles detaches roles from all of the group's policies.
func RemoveRoles(db *store.DB, orgID, groupUUID string, roleUUIDs []string) error {
	var groupID int64
	var pd, ad, sys int
	if err := db.QueryRow(`SELECT g.id, g.platform_default, g.admin_default, g.system FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, groupUUID, orgID).Scan(&groupID, &pd, &ad, &sys); err != nil {
		return err
	}
	if pd != 0 {
		return fmt.Errorf("default access cannot be modified")
	}
	if ad != 0 {
		return fmt.Errorf("default admin access cannot be modified")
	}
	if sys != 0 {
		return ErrProtected{Action: "REMOVE ROLES", Kind: "system"}
	}
	roleIDs, err := resolveRoleIDs(db, orgID, roleUUIDs)
	if err != nil {
		return err
	}
	for _, roleID := range roleIDs {
		if _, err := db.Exec(`DELETE FROM policy_roles WHERE policy_id IN
			(SELECT id FROM policies WHERE group_id = ?) AND role_id = ?`, groupID, roleID); err != nil {
			return err
		}
	}
	return nil
}

// RoleFilter mirrors upstream's GET /groups/{uuid}/roles/ query
// (management/group/view.py obtain_roles): Exclude lists the roles the group
// does not have yet (what the UI offers in "Add role"); Name, DisplayName and
// Description are case-insensitive contains filters (role_name,
// role_display_name, role_description); System filters on the system flag
// (role_system). OrderBy is "name" (default), "display_name", "modified" or
// "policyCount".
type RoleFilter struct {
	Exclude     bool
	Name        string
	DisplayName string
	Description string
	System      *bool
	OrderBy     string
	Desc        bool
}

// Roles returns the roles a group holds through its policies or, with
// f.Exclude, the org and public roles it does not hold. total counts every
// match, independent of limit and offset.
func Roles(db *store.DB, orgID, groupUUID string, f RoleFilter, limit, offset int) (items []role.Role, total int, err error) {
	var groupID int64
	err = db.QueryRow(`SELECT g.id FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, groupUUID, orgID).Scan(&groupID)
	if err != nil {
		return nil, 0, err
	}
	held := `EXISTS (SELECT 1 FROM policy_roles prl
		JOIN policies pol ON pol.id = prl.policy_id
		WHERE prl.role_id = r.id AND pol.group_id = ?)`
	if f.Exclude {
		held = "NOT " + held
	}
	where := ` (t.org_id = ? OR t.tenant_name = 'public') AND ` + held
	args := []any{orgID, groupID}
	contains := func(column, value string) {
		if value != "" {
			where += ` AND LOWER(` + column + `) LIKE ?` + store.LikeEscape
			args = append(args, store.ContainsPattern(strings.ToLower(value)))
		}
	}
	contains("r.name", f.Name)
	contains("r.display_name", f.DisplayName)
	contains("COALESCE(r.description,'')", f.Description)
	if f.System != nil {
		where += ` AND r.system = ?`
		if *f.System {
			args = append(args, 1)
		} else {
			args = append(args, 0)
		}
	}
	order := "LOWER(r.name)"
	switch f.OrderBy {
	case "", "name":
	case "display_name":
		order = "LOWER(r.display_name)"
	case "modified":
		order = "r.modified"
	case "policyCount":
		order = role.PolicyCountExpr
	default:
		return nil, 0, fmt.Errorf("invalid order_by")
	}
	if f.Desc {
		order += " DESC"
	}
	// uuid breaks ties so pages do not overlap.
	order += ", r.uuid"
	from := ` FROM roles r JOIN tenants t ON t.id = r.tenant_id WHERE`
	if err := db.QueryRow(`SELECT COUNT(*)`+from+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append([]any{}, args...)
	if f.OrderBy == "policyCount" {
		pageArgs = append(pageArgs, orgID) // role.PolicyCountExpr placeholder
	}
	rows, err := db.Query(`SELECT r.uuid, r.name, r.display_name, COALESCE(r.description,''), r.system,
		COALESCE(r.created,''), COALESCE(r.modified,'')`+from+where+` ORDER BY `+order+` LIMIT ? OFFSET ?`,
		append(pageArgs, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	items = []role.Role{}
	for rows.Next() {
		var r role.Role
		var system int
		if err := rows.Scan(&r.UUID, &r.Name, &r.DisplayName, &r.Description, &system, &r.Created, &r.Modified); err != nil {
			return nil, 0, err
		}
		r.System = system != 0
		items = append(items, r)
	}
	return items, total, rows.Err()
}

// Members returns the principals of a group (members tab).
// Members lists the principals in a tenant group. It shares the principal
// filters, so members come back with the same stored profile contract and the
// same default status=enabled as GET /principals/.
func Members(db *store.DB, orgID, groupUUID string, f principal.Filter) (items []principal.Principal, total int, err error) {
	var found int
	err = db.QueryRow(`SELECT COUNT(*) FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, groupUUID, orgID).Scan(&found)
	if err != nil {
		return nil, 0, err
	}
	if found == 0 {
		return nil, 0, sql.ErrNoRows
	}
	f.GroupUUID = groupUUID
	return principal.List(db, orgID, f)
}

// reservedNames mirrors validate_group_name.
var reservedNames = map[string]bool{"default access": true, "custom default access": true}

// ErrReservedName mirrors the Django reserved-name validation.
type ErrReservedName struct{ Name string }

func (e ErrReservedName) Error() string {
	return e.Name + " is reserved, please use another name."
}

// ErrDuplicate is returned when the name is taken in the tenant.
type ErrDuplicate struct{ Name string }

func (e ErrDuplicate) Error() string {
	return "group " + e.Name + " already exists"
}

// Create inserts a tenant group (no policy until roles are assigned).
func Create(db *store.DB, orgID, name, description string) (Group, error) {
	if name == "" {
		return Group{}, fmt.Errorf("name is required")
	}
	if len(name) > 150 {
		return Group{}, fmt.Errorf("name is too long (max 150)")
	}
	if reservedNames[strings.ToLower(name)] {
		return Group{}, ErrReservedName{Name: name}
	}
	uuid := store.NewUUID()
	now := store.Now()
	_, err := db.Exec(`INSERT INTO groups(uuid, name, description, created, modified, tenant_id)
		VALUES(?, ?, ?, ?, ?, (SELECT id FROM tenants WHERE org_id=?))`,
		uuid, name, description, now, now, orgID)
	if err != nil {
		if isUniqueViolation(err) {
			return Group{}, ErrDuplicate{Name: name}
		}
		return Group{}, err
	}
	return Get(db, orgID, uuid)
}

func isUniqueViolation(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "duplicate key value")
}

// ErrUnknownPrincipals lists usernames that do not exist in the tenant.
type ErrUnknownPrincipals struct{ Names []string }

func (e ErrUnknownPrincipals) Error() string {
	return fmt.Sprintf("User(s) %v not found", e.Names)
}

// AddMembers adds existing tenant principals to a group. Unknown usernames
// return ErrUnknownPrincipals (the HTTP layer answers 404, like upstream).
func AddMembers(db *store.DB, orgID, groupUUID string, usernames []string) error {
	return ChangeMembers(db, orgID, groupUUID, "user", usernames, true)
}

// RemoveMembers removes principals from a group; unknown names return
// ErrUnknownPrincipals (404 at the HTTP layer).
func RemoveMembers(db *store.DB, orgID, groupUUID string, usernames []string) error {
	return ChangeMembers(db, orgID, groupUUID, "user", usernames, false)
}

// ChangeMembers updates a tenant group's membership for one principal type.
func ChangeMembers(db *store.DB, orgID, groupUUID, principalType string, usernames []string, add bool) error {
	return ChangeMembersBatch(db, orgID, groupUUID,
		[]MemberChange{{PrincipalType: principalType, Usernames: usernames}}, add)
}

// MemberChange names the principals of one type to add or remove.
type MemberChange struct {
	PrincipalType string
	Usernames     []string
}

// ChangeMembersBatch applies membership changes for several principal types
// in one transaction: either every change applies or none does.
func ChangeMembersBatch(db *store.DB, orgID, groupUUID string, changes []MemberChange, add bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var groupID int64
	var pd, admin, system int
	if err := tx.QueryRow(`SELECT g.id, g.platform_default, g.admin_default, g.system FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, groupUUID, orgID).Scan(&groupID, &pd, &admin, &system); err != nil {
		return err
	}
	action := "REMOVE"
	if add {
		action = "ADD"
	}
	if pd != 0 {
		return ErrProtected{Action: action, Kind: "platform_default"}
	}
	for _, change := range changes {
		if change.PrincipalType == "service-account" && admin != 0 && add {
			return ErrProtected{Action: action, Kind: "admin_default"}
		}
	}
	// Upstream refuses principal changes on system groups. Bootstrap and
	// Keycloak sync manage those memberships directly, not through here.
	if system != 0 {
		return ErrProtected{Action: action, Kind: "system"}
	}
	for _, change := range changes {
		if err := changeMembersTx(tx, orgID, groupID, change, add); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func changeMembersTx(tx *store.Tx, orgID string, groupID int64, change MemberChange, add bool) error {
	lowered := map[string]bool{}
	var distinct []string
	for _, u := range change.Usernames {
		u = strings.ToLower(u)
		if !lowered[u] {
			lowered[u] = true
			distinct = append(distinct, u)
		}
	}
	if len(distinct) == 0 {
		return nil
	}
	placeholders := make([]string, 0, len(distinct))
	args := []any{orgID, change.PrincipalType}
	for _, u := range distinct {
		placeholders = append(placeholders, "?")
		args = append(args, u)
	}
	rows, err := tx.Query(`SELECT id, username FROM principals WHERE tenant_id =
		(SELECT id FROM tenants WHERE org_id = ?) AND type = ?
		AND cross_account = 0 AND username IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	idByName := map[string]int64{}
	for rows.Next() {
		var id int64
		var u string
		if err := rows.Scan(&id, &u); err != nil {
			_ = rows.Close()
			return err
		}
		idByName[strings.ToLower(u)] = id
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var missing []string
	for _, u := range distinct {
		if _, ok := idByName[u]; !ok {
			missing = append(missing, u)
		}
	}
	if len(missing) > 0 {
		return ErrUnknownPrincipals{Names: missing}
	}
	for _, u := range distinct {
		if add {
			if _, err := tx.Exec(`INSERT INTO group_principals(group_id, principal_id)
				VALUES(?, ?) ON CONFLICT(group_id, principal_id) DO NOTHING`,
				groupID, idByName[u]); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`DELETE FROM group_principals WHERE group_id=? AND principal_id=?`,
				groupID, idByName[u]); err != nil {
				return err
			}
		}
	}
	return nil
}

type ErrProtected struct{ Action, Kind string }

func (e ErrProtected) Error() string {
	return e.Action + " cannot be performed on " + e.Kind + " groups."
}

// Update renames/re-describes a group, honoring Django's default-group guards.
func Update(db *store.DB, orgID, uuid, name, description string, setDescription bool) (Group, error) {
	if name == "" {
		return Group{}, fmt.Errorf("name is required")
	}
	if len(name) > 150 {
		return Group{}, fmt.Errorf("name is too long (max 150)")
	}
	if reservedNames[strings.ToLower(name)] {
		return Group{}, ErrReservedName{Name: name}
	}
	var id int64
	var pd, ad, sys int
	if err := db.QueryRow(`SELECT g.id, g.platform_default, g.admin_default, g.system FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, uuid, orgID).Scan(&id, &pd, &ad, &sys); err != nil {
		return Group{}, err
	}
	if pd != 0 {
		return Group{}, ErrProtected{Action: "UPDATE", Kind: "platform_default"}
	}
	if ad != 0 {
		return Group{}, fmt.Errorf("default admin access cannot be modified")
	}
	// Upstream protect_special_groups("update") refuses system groups, such as
	// the reporting bootstrap group the operator manages.
	if sys != 0 {
		return Group{}, ErrProtected{Action: "UPDATE", Kind: "system"}
	}
	if setDescription {
		if _, err := db.Exec(`UPDATE groups SET name=?, description=?, modified=? WHERE id=?`,
			name, description, store.Now(), id); err != nil {
			return Group{}, mapUnique(err, name)
		}
	} else {
		if _, err := db.Exec(`UPDATE groups SET name=?, modified=? WHERE id=?`,
			name, store.Now(), id); err != nil {
			return Group{}, mapUnique(err, name)
		}
	}
	return Get(db, orgID, uuid)
}

func mapUnique(err error, name string) error {
	if isUniqueViolation(err) {
		return ErrDuplicate{Name: name}
	}
	return err
}

// Delete removes a custom group (memberships cascade).
func Delete(db *store.DB, orgID, uuid string) error {
	var id int64
	var pd, ad, sys int
	if err := db.QueryRow(`SELECT g.id, g.platform_default, g.admin_default, g.system FROM groups g
		JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`, uuid, orgID).Scan(&id, &pd, &ad, &sys); err != nil {
		return err
	}
	if pd != 0 {
		return ErrProtected{Action: "DELETE", Kind: "platform_default"}
	}
	if ad != 0 {
		return ErrProtected{Action: "DELETE", Kind: "admin_default"}
	}
	// Upstream protect_special_groups("delete") refuses system groups. Deleting
	// the reporting bootstrap group would drop the reporting clients' grants.
	if sys != 0 {
		return ErrProtected{Action: "DELETE", Kind: "system"}
	}
	_, err := db.Exec(`DELETE FROM groups WHERE id=?`, id)
	return err
}

// Get returns one tenant group by uuid.
func Get(db *store.DB, orgID, uuid string) (Group, error) {
	var g Group
	var desc string
	var pd, ad, sys int
	err := db.QueryRow(`SELECT g.uuid, g.name, COALESCE(g.description,''),
		(SELECT COUNT(*) FROM group_principals WHERE group_id = g.id),
		(SELECT COUNT(DISTINCT r.id) FROM policies pol
			JOIN policy_roles pr ON pr.policy_id = pol.id
			JOIN roles r ON r.id = pr.role_id
			WHERE pol.group_id = g.id),
		g.platform_default, g.admin_default, g.system, COALESCE(g.created,''), COALESCE(g.modified,'')
		FROM groups g JOIN tenants t ON t.id = g.tenant_id
		WHERE g.uuid = ? AND t.org_id = ?`,
		uuid, orgID).Scan(&g.UUID, &g.Name, &desc, &g.PrincipalCount, &g.RoleCount,
		&pd, &ad, &sys, &g.Created, &g.Modified)
	if err != nil {
		return Group{}, err
	}
	g.Description = desc
	g.PlatformDefault = pd != 0
	g.AdminDefault = ad != 0
	g.System = sys != 0
	return g, nil
}
