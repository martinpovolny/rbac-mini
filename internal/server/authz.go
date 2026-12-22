package server

import (
	"net/http"
	"strings"

	"rbac-go/internal/access"
	"rbac-go/internal/identity"
)

const v1Prefix = "/api/rbac/v1/"

// forbiddenDetail is the upstream insights-rbac 403 message.
const forbiddenDetail = "You do not have permission to perform this action."

// rbacGrant is one required rbac:<resource>:<verb> permission.
type rbacGrant struct{ resource, verb string }

// authorize is the RBAC-on-RBAC gate in front of every handler. The gateway
// authenticates (JWT -> x-rh-identity) but does not authorize, so without
// this any authenticated user could rewrite RBAC, e.g. add themselves to an
// admin-roled group.
//
// Rules (a deliberate subset of upstream's *AccessPermission classes):
//   - org admins pass;
//   - /access/, status, ready and metrics are open to any authenticated caller
//     (koku reads /access/ as the end user);
//   - roles/groups/principals/permissions reads need rbac:<resource>:read,
//     writes need rbac:<resource>:write (verb and resource accept "*");
//     GET /roles/?system=true (the list, which filters to system roles) is open
//     like upstream, unless username= or add_fields=groups_in[_count] asks
//     for a user's roles or the org's groups;
//   - changing group membership (POST/DELETE .../groups/{uuid}/principals/)
//     additionally needs rbac:principal:write;
//   - anything else that mutates is org-admin only;
//   - only unconditional grants count: rbac-mini cannot scope RBAC resources,
//     so a grant carrying resourceDefinitions never widens into an unscoped
//     one. The same permission also held unscoped through another role still
//     counts (access.Entry.Unconditional).
//
// A missing or malformed identity is let through so the handler answers its
// usual 401. A failing access lookup is returned as an error and must be
// answered as 5xx, never as allowed.
func (s *Server) authorize(r *http.Request) (bool, error) {
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	user, err := identity.Parse(r.Header.Get("X-Rh-Identity"))
	if err != nil {
		return true, nil
	}
	if user.Admin {
		return true, nil
	}
	need, open := requiredGrants(r, safe)
	if open {
		return true, nil
	}
	if len(need) == 0 {
		return false, nil // mutating request on a path with no delegated rule
	}
	entries, err := access.Query(s.db, user.OrgID, user.Username, user.PrincipalType(), []string{"rbac"}, false)
	if err != nil {
		return false, err
	}
	for _, g := range need {
		if !hasGrant(entries, g) {
			return false, nil
		}
	}
	return true, nil
}

// requiredGrants maps a request to the rbac grants it needs. open means no
// grant is needed; an empty need with open=false means org admin only.
func requiredGrants(r *http.Request, safe bool) (need []rbacGrant, open bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, v1Prefix)
	if !ok {
		return nil, safe // /metrics/ etc.: reads open, writes admin only
	}
	segments := strings.Split(strings.Trim(rest, "/"), "/")
	var resource string
	switch segments[0] {
	case "roles":
		resource = "role"
	case "groups":
		resource = "group"
	case "principals":
		resource = "principal"
	case "permissions":
		resource = "permission"
	default: // access, status, ready, unknown
		return nil, safe
	}
	if safe {
		// Only the list route filters on ?system=; detail and /access/ ignore
		// it, so honouring it there would expose custom roles. Same exact
		// "true" the handler's queryBoolPtr accepts.
		// The open system-role list must not reveal more than system roles:
		// username= shows a user's roles and groups_in/groups_in_count name
		// the org's groups, so both need rbac:role:read like any other read.
		q := r.URL.Query()
		if resource == "role" && len(segments) == 1 && q.Get("system") == "true" &&
			q.Get("username") == "" && !requestsGroupFields(q.Get("add_fields")) {
			return nil, true
		}
		return []rbacGrant{{resource, "read"}}, false
	}
	if resource == "permission" {
		return nil, false // the permission catalog is read-only
	}
	need = []rbacGrant{{resource, "write"}}
	if resource == "group" && len(segments) == 3 && segments[2] == "principals" {
		need = append(need, rbacGrant{"principal", "write"})
	}
	return need, false
}

// hasGrant reports whether entries hold an unconditional rbac permission
// matching g, honouring "*" for resource and verb.
func hasGrant(entries []access.Entry, g rbacGrant) bool {
	for _, e := range entries {
		if !e.Unconditional {
			continue
		}
		parts := strings.Split(e.Permission, ":")
		if len(parts) != 3 || parts[0] != "rbac" {
			continue
		}
		if (parts[1] == g.resource || parts[1] == "*") && (parts[2] == g.verb || parts[2] == "*") {
			return true
		}
	}
	return false
}

// canReadRoles reports whether the caller may see the org's role list: org
// admins, or an unconditional rbac:role:read grant. GET /groups/{uuid}/roles/
// needs only group read, so its exclude=true candidate list (roles the group
// does not hold) asks this too, as upstream builds that list from the
// caller's visible roles (get_role_queryset).
func (s *Server) canReadRoles(user identity.User) (bool, error) {
	if user.Admin {
		return true, nil
	}
	entries, err := access.Query(s.db, user.OrgID, user.Username, user.PrincipalType(), []string{"rbac"}, false)
	if err != nil {
		return false, err
	}
	return hasGrant(entries, rbacGrant{"role", "read"}), nil
}

// requestsGroupFields reports whether add_fields asks for groups_in or
// groups_in_count, which name the org's groups.
func requestsGroupFields(addFields string) bool {
	for _, field := range strings.Split(addFields, ",") {
		if field == "groups_in" || field == "groups_in_count" {
			return true
		}
	}
	return false
}
