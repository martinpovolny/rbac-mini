package seed

import (
	"database/sql"
	"fmt"
	"strings"

	"rbac-go/internal/store"
)

// adminRoles is the on-prem seed set (mirrors the operator
// rbac_seed/data/*.roles.json admin_default roles koku needs:
// cost-management for the UI/API, sources for the Integrations tab, rbac for
// the User Access pages).
// These attach to public "Default admin access" via seedDefaultAdminGroup.
// description matches operator JSON for the UI Roles table column.
var adminRoles = []struct{ name, permission, description string }{
	{
		name:        "Cost Administrator",
		permission:  "cost-management:*:*",
		description: "Perform any available operation on cost management resources.",
	},
	{
		name:        "Sources administrator",
		permission:  "sources:*:*",
		description: "Perform any available operation on any source.",
	},
	// Upstream's "User Access administrator" parity: org admins already pass
	// every RBAC API check (SPEC §6.1), and listing rbac:*:* in their /access/
	// lets the RBAC UI show the User Access pages. An org admin can also bind
	// the role to a group to delegate RBAC administration.
	{
		name:        "RBAC Administrator",
		permission:  "rbac:*:*",
		description: "Perform any available operation on RBAC roles, groups and principals.",
	},
}

// packagedRoles are operator system roles that are NOT admin_default and must
// not be linked to Default admin access. display_name and description match
// operator JSON casing / copy (lowercase "administrator" / "viewer").
var packagedRoles = []struct {
	name, displayName, description string
	permissions                    []string
}{
	{
		name:        "Cost Price List Administrator",
		displayName: "Cost Price List administrator",
		description: "Perform read and write operations on cost models.",
		permissions: []string{
			"cost-management:cost_model:*",
			"cost-management:settings:*",
		},
	},
	{
		name:        "Cost Price List Viewer",
		displayName: "Cost Price List viewer",
		description: "Perform read operations on cost models.",
		permissions: []string{
			"cost-management:cost_model:read",
			"cost-management:settings:read",
		},
	},
	// Delegated read-only IAM access (see SPEC "Authorization"). Not
	// admin_default or platform_default: nobody holds it until an org admin
	// binds it to a group. RBAC Administrator is in adminRoles.
	{
		name:        "RBAC Principal Viewer",
		displayName: "RBAC Principal Viewer",
		description: "Read the list of users in the organization.",
		permissions: []string{"rbac:principal:read"},
	},
	{
		name:        "Cost OpenShift Viewer",
		displayName: "Cost OpenShift viewer",
		description: "Perform read operations on cost reports related to OpenShift sources.",
		permissions: []string{
			"cost-management:openshift.cluster:*",
		},
	},
}

// defaultAdminGroup is the public tenant group Django's seed_group() creates
// for every admin_default role; org admins inherit it through the identity
// header's is_org_admin (access.Query's admin clause).
const defaultAdminGroup = "Default admin access"

// permissionCatalog mirrors the operator's rbac_seed/data/*.permissions.json.
// The RBAC UI role wizard lists these (allowed_only, exclude_globals) to build
// custom roles, so the granular entries must exist even though the seeded
// administrator roles only grant the application-wide permission.
var permissionCatalog = map[string]map[string][]string{
	"cost-management": {
		"aws.account":             {"*", "read"},
		"aws.organizational_unit": {"*", "read"},
		"azure.subscription_guid": {"*", "read"},
		"gcp.account":             {"*", "read"},
		"gcp.project":             {"*", "read"},
		"openshift.cluster":       {"*", "read"},
		"openshift.node":          {"*", "read"},
		"openshift.project":       {"*", "read"},
		"cost_model":              {"*", "read", "write"},
		"settings":                {"*", "read", "write"},
		"*":                       {"*"},
	},
	"rbac": {
		"group":      {"*", "read", "write"},
		"role":       {"*", "read", "write"},
		"principal":  {"*", "read", "write"},
		"permission": {"*", "read"},
		"*":          {"*"},
	},
	"sources": {
		"*": {"*"},
	},
}

// Seed loads the on-prem role/permission set (mirrors
// operator/internal/resources/rbac_seed/data/*.json plus
// `manage.py seeds --skip-notifications`). Idempotent: safe to run on every
// deploy like the operator migration Job. Only portable SQL: INSERT ..
// ON CONFLICT DO NOTHING (SQLite + Postgres) plus SELECT-then-INSERT inside
// one transaction for the access row.
func Seed(db *store.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`INSERT INTO tenants(org_id, tenant_name, ready)
		VALUES('public','public',1) ON CONFLICT(org_id) DO NOTHING`); err != nil {
		return err
	}
	var tenantID int64
	if err := tx.QueryRow(`SELECT id FROM tenants WHERE org_id='public'`).Scan(&tenantID); err != nil {
		return err
	}

	// Permission catalog first: the role grants below and the UI wizard share
	// it, and ON CONFLICT keeps re-runs free of duplicates.
	for app, resources := range permissionCatalog {
		for resource, verbs := range resources {
			for _, verb := range verbs {
				permission := app + ":" + resource + ":" + verb
				if _, err := tx.Exec(`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
					VALUES(?, ?, ?, ?, ?) ON CONFLICT(permission) DO NOTHING`,
					app, resource, verb, permission, tenantID); err != nil {
					return err
				}
			}
		}
	}
	for _, role := range adminRoles {
		if err := seedRole(tx, tenantID, role.name, role.permission, role.description); err != nil {
			return err
		}
	}
	for _, role := range packagedRoles {
		if err := seedPackagedRole(tx, tenantID, role.name, role.displayName, role.description, role.permissions); err != nil {
			return err
		}
	}
	if err := seedDefaultAdminGroup(tx, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// seedDefaultAdminGroup mirrors Django's seed_group(): one public tenant
// group carrying every admin_default role. Without it an org admin — who has
// no explicit group membership — gets an empty /access/ and the UI hides
// everything. Idempotent, including on databases seeded before the group
// existed.
func seedDefaultAdminGroup(tx *store.Tx, tenantID int64) error {
	groupID, err := getOrCreate(tx,
		`SELECT id FROM groups WHERE name=? AND tenant_id=?`, []any{defaultAdminGroup, tenantID},
		`INSERT INTO groups(uuid, name, description, system, admin_default, created, modified, tenant_id)
		 VALUES(?, ?, 'This group contains the roles that all org admin users inherit by default.', 1, 1, ?, ?, ?)
		 ON CONFLICT(name, tenant_id) DO NOTHING`, store.NewUUID(), defaultAdminGroup, store.Now(), store.Now(), tenantID)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE groups SET admin_default=1, system=1,
		created=COALESCE(NULLIF(created,''), ?),
		modified=COALESCE(NULLIF(modified,''), ?) WHERE id=?`, store.Now(), store.Now(), groupID); err != nil {
		return err
	}
	policyID, err := getOrCreate(tx,
		`SELECT id FROM policies WHERE name=? AND tenant_id=?`, []any{defaultAdminGroup, tenantID},
		`INSERT INTO policies(uuid, name, group_id, system, tenant_id)
		 VALUES(?, ?, ?, 1, ?)
		 ON CONFLICT(name, tenant_id) DO NOTHING`, store.NewUUID(), defaultAdminGroup, groupID, tenantID)
	if err != nil {
		return err
	}
	for _, role := range adminRoles {
		var roleID int64
		if err := tx.QueryRow(`SELECT id FROM roles WHERE name=? AND tenant_id=?`,
			role.name, tenantID).Scan(&roleID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO policy_roles(policy_id, role_id)
			VALUES(?, ?) ON CONFLICT(policy_id, role_id) DO NOTHING`, policyID, roleID); err != nil {
			return err
		}
	}
	return nil
}

// seedRole upserts one system admin_default role with a single permission grant.
func seedRole(tx *store.Tx, tenantID int64, name, permission, description string) error {
	return seedRoleWithFlags(tx, tenantID, name, name, description, []string{permission}, true)
}

// seedPackagedRole upserts a system role that is not admin_default and is not
// attached to Default admin access. Used for operator packaged roles such as
// Cost Price List Administrator/Viewer and Cost OpenShift Viewer.
func seedPackagedRole(tx *store.Tx, tenantID int64, name, displayName, description string, permissions []string) error {
	return seedRoleWithFlags(tx, tenantID, name, displayName, description, permissions, false)
}

// seedRoleWithFlags upserts a system role and its access grants. When
// adminDefault is true the role is marked admin_default (Default admin access
// path); otherwise admin_default stays 0. description is operator-parity copy
// for the UI Roles table.
func seedRoleWithFlags(tx *store.Tx, tenantID int64, name, displayName, description string, permissions []string, adminDefault bool) error {
	adminDefaultFlag := 0
	if adminDefault {
		adminDefaultFlag = 1
	}
	roleID, err := getOrCreate(tx,
		`SELECT id FROM roles WHERE name=? AND tenant_id=?`, []any{name, tenantID},
		`INSERT INTO roles(uuid, name, display_name, description, system, created, modified, tenant_id)
		 VALUES(?, ?, ?, ?, 1, ?, ?, ?)
		 ON CONFLICT(name, tenant_id) DO NOTHING`, store.NewUUID(), name, displayName, description, store.Now(), store.Now(), tenantID)
	if err != nil {
		return err
	}
	// Existing databases may predate admin_default / display_name / description;
	// upgrade the row in place to match the current seed contract.
	if _, err := tx.Exec(`UPDATE roles SET admin_default=?, platform_default=0, system=1,
		display_name=?, description=?, created=COALESCE(NULLIF(created,''), ?),
		modified=COALESCE(NULLIF(modified,''), ?) WHERE id=?`,
		adminDefaultFlag, displayName, description, store.Now(), store.Now(), roleID); err != nil {
		return err
	}
	for _, permission := range permissions {
		parts := strings.Split(permission, ":")
		if len(parts) != 3 {
			return fmt.Errorf("invalid seed permission %q", permission)
		}
		permID, err := getOrCreate(tx,
			`SELECT id FROM permissions WHERE permission=?`, []any{permission},
			`INSERT INTO permissions(application, resource_type, verb, permission, tenant_id)
			 VALUES(?,?,?, ?, ?)
			 ON CONFLICT(permission) DO NOTHING`, parts[0], parts[1], parts[2], permission, tenantID)
		if err != nil {
			return err
		}
		var accessID int64
		if err := tx.QueryRow(`SELECT id FROM access WHERE role_id=? AND permission_id=?`,
			roleID, permID).Scan(&accessID); err == sql.ErrNoRows {
			if _, err := tx.Exec(`INSERT INTO access(role_id, permission_id, tenant_id)
				VALUES(?,?,?)`, roleID, permID, tenantID); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	return nil
}

// ReportingGroupName is the bootstrap group for reporting service accounts.
// LegacyReportingGroupName is its name before COST-8706; Bootstrap renames
// that group in place, and Keycloak sync still accepts the old name.
const (
	ReportingGroupName       = "Cost Management reporting service accounts"
	LegacyReportingGroupName = "CI Test Admin"
)

// Bootstrap wires an org for on-prem CMMO / service-account use: tenant +
// reporting group carrying the seeded Sources administrator role + one
// principal per username. Principals are type=service-account so Keycloak
// sync prune (which only deletes type=user) cannot remove them: service
// accounts like service-account-cost-management-operator are not in Keycloak's
// user list. Idempotent; a
// re-run removes any leftover Cost Administrator bind on this policy and
// ensures Sources administrator is present (COST-8231). Other roles an admin
// attached via the group roles API are left alone. Empty / whitespace-only
// usernames are skipped.
func Bootstrap(db *store.DB, orgID, accountID string, usernames []string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`INSERT INTO tenants(org_id, tenant_name, account_id, ready)
		VALUES(?, 'acct'||?, ?, 1) ON CONFLICT(org_id) DO NOTHING`,
		orgID, accountID, accountID); err != nil {
		return err
	}
	var tenantID int64
	if err := tx.QueryRow(`SELECT id FROM tenants WHERE org_id=?`, orgID).Scan(&tenantID); err != nil {
		return err
	}
	// The bootstrap policy name is tenant-unique, so the group that owns it is
	// the bootstrap group, whatever its current name or system flag: earlier
	// releases adopted any group named "CI Test Admin" (including customer
	// groups with system=0), and administrators may have renamed it. Migrate
	// that row in place to preserve its UUID, memberships, and role bindings.
	const reportingPolicyName = "CI Test Admin Policy"
	var policyID int64
	var ownerID sql.NullInt64
	err = tx.QueryRow(`SELECT id, group_id FROM policies WHERE tenant_id=? AND name=?`,
		tenantID, reportingPolicyName).Scan(&policyID, &ownerID)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("find reporting service accounts policy: %w", err)
	}
	// Another group already using the reporting name blocks both migration and
	// creation; never adopt or rename a customer's group.
	var conflict struct {
		id     int64
		system int
	}
	switch cerr := tx.QueryRow(`SELECT id, system FROM groups WHERE tenant_id=? AND name=?`,
		tenantID, ReportingGroupName).Scan(&conflict.id, &conflict.system); {
	case cerr == sql.ErrNoRows:
	case cerr != nil:
		return fmt.Errorf("check reporting service accounts group: %w", cerr)
	case ownerID.Valid && conflict.id == ownerID.Int64:
	case conflict.system != 1 || ownerID.Valid:
		return fmt.Errorf("org %s already has a group named %q that bootstrap does not manage; "+
			"rename or delete that group, then rerun bootstrap", orgID, ReportingGroupName)
	}
	if ownerID.Valid {
		if _, err := tx.Exec(`UPDATE groups SET name=?, system=1, modified=?
			WHERE id=? AND (name<>? OR system<>1)`,
			ReportingGroupName, store.Now(), ownerID.Int64, ReportingGroupName); err != nil {
			return fmt.Errorf("migrate reporting service accounts group: %w", err)
		}
	}
	groupID, err := getOrCreate(tx,
		`SELECT id FROM groups WHERE name=? AND tenant_id=? AND system=1`, []any{ReportingGroupName, tenantID},
		`INSERT INTO groups(uuid, name, description, system, created, modified, tenant_id)
		 VALUES(?, ?, 'CMMO / service-account Sources access', 1, ?, ?, ?)
		 ON CONFLICT(name, tenant_id) DO NOTHING`, store.NewUUID(), ReportingGroupName, store.Now(), store.Now(), tenantID)
	if err != nil {
		return fmt.Errorf("resolve reporting service accounts group: %w", err)
	}
	switch {
	case policyID == 0:
		if _, err := tx.Exec(`INSERT INTO policies(uuid, name, group_id, tenant_id) VALUES(?, ?, ?, ?)`,
			store.NewUUID(), reportingPolicyName, groupID, tenantID); err != nil {
			return fmt.Errorf("create reporting service accounts policy: %w", err)
		}
		if err := tx.QueryRow(`SELECT id FROM policies WHERE tenant_id=? AND name=?`,
			tenantID, reportingPolicyName).Scan(&policyID); err != nil {
			return fmt.Errorf("resolve reporting service accounts policy: %w", err)
		}
	case !ownerID.Valid:
		// A policy whose group was deleted lost its owner; reattach it.
		if _, err := tx.Exec(`UPDATE policies SET group_id=? WHERE id=?`, groupID, policyID); err != nil {
			return fmt.Errorf("attach reporting service accounts policy: %w", err)
		}
	}
	var sourcesRoleID, costAdminRoleID int64
	if err := tx.QueryRow(`SELECT r.id FROM roles r
		JOIN tenants t ON t.id = r.tenant_id
		WHERE r.name='Sources administrator' AND t.tenant_name='public'`).Scan(&sourcesRoleID); err != nil {
		return err
	}
	if err := tx.QueryRow(`SELECT r.id FROM roles r
		JOIN tenants t ON t.id = r.tenant_id
		WHERE r.name='Cost Administrator' AND t.tenant_name='public'`).Scan(&costAdminRoleID); err != nil {
		return err
	}
	// Strip leftover Cost Administrator from older bootstrap runs only; do
	// not wipe other roles an admin may have attached via the API.
	if _, err := tx.Exec(`DELETE FROM policy_roles WHERE policy_id=? AND role_id=?`,
		policyID, costAdminRoleID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO policy_roles(policy_id, role_id)
		VALUES(?, ?) ON CONFLICT(policy_id, role_id) DO NOTHING`, policyID, sourcesRoleID); err != nil {
		return err
	}
	for _, username := range usernames {
		username = strings.TrimSpace(strings.ToLower(username))
		if username == "" {
			continue
		}
		// ON CONFLICT upgrades legacy type=user rows so sync prune cannot
		// delete gateway SA usernames after a re-bootstrap.
		if _, err := tx.Exec(`INSERT INTO principals(uuid, username, type, tenant_id)
			VALUES(?, ?, 'service-account', ?)
			ON CONFLICT(username, tenant_id) DO UPDATE SET type='service-account'`,
			store.NewUUID(), username, tenantID); err != nil {
			return err
		}
		var principalID int64
		if err := tx.QueryRow(`SELECT id FROM principals WHERE username=? AND tenant_id=?`,
			username, tenantID).Scan(&principalID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO group_principals(group_id, principal_id)
			VALUES(?, ?) ON CONFLICT(group_id, principal_id) DO NOTHING`,
			groupID, principalID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// getOrCreate selects the row id, inserting (which may be a no-op on
// conflict) and re-selecting when absent.
func getOrCreate(tx *store.Tx, selectQ string, selectArgs []any, insertQ string, insertArgs ...any) (int64, error) {
	var id int64
	err := tx.QueryRow(selectQ, selectArgs...).Scan(&id)
	if err == nil {
		return id, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}
	if _, err := tx.Exec(insertQ, insertArgs...); err != nil {
		return 0, err
	}
	err = tx.QueryRow(selectQ, selectArgs...).Scan(&id)
	return id, err
}
