#!/usr/bin/env python3
"""Deterministic multi-org fixture for the rbac-go load test (COST-8626).

Stdlib only. Generates plain INSERT statements for a many-tenant database and
is the single source of truth for the identity rules the load generator uses,
so the database and the X-Rh-Identity headers cannot drift apart.

  # seed (rbac-go migrate + seed must already have run: the public tenant and
  # the permission catalog are referenced, not created)
  python3 go_fixture.py sql --orgs 1000 --groups 10 --principals 10 \\
      | docker exec -i rbac-baseline-db psql -U postgres -d rbacgo -v ON_ERROR_STOP=1 -q

  # check a running service answers every sampled identity with exactly its
  # own org's grants, resource filters included (tenant isolation under volume)
  python3 go_fixture.py verify --base-url http://localhost:18093 --orgs 1000 ...

Shape per org (org ids ORG_BASE, ORG_BASE+1, ...):
  * 1 tenant, `--principals` principals `loaduser-<org_id>-<i>`, `--groups` groups
  * principal i is in group i % groups (round robin), each group has 1 policy
  * 1 role per org, bound to every group's policy, with ACCESS_PER_ROLE access
    rows on seeded cost-management permissions; which permissions rotates with
    the org index, so one org's grants differ from its neighbours' and a
    cross-org leak is detectable
  * the first access row of each role carries one resource_definitions row with
    an attributeFilter blob (1 in 3, about 30% of access rows)
  * org admins: an even spread, floor(principals * fraction) per org, written to
    both the is_org_admin column and the identity header. They also inherit
    the seeded "Default admin access" group (cost-management:*:*) through the
    admin_default clause of access.Query
  * 2% of principals are is_active=0 and must get an empty access list

Everything is derived from indexes: no RNG, so two runs produce identical SQL.
"""

import argparse
import base64
import collections
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from fractions import Fraction

ORG_BASE = 100001
ACCESS_PER_ROLE = 3
INACTIVE_PERIOD = 50  # one inactive principal per 50 = 2%
TIMESTAMP = "2026-01-01T00:00:00.000000000Z"  # store.TimestampLayout, fixed for determinism
ADMIN_DEFAULT_PERMISSION = "cost-management:*:*"  # via seeded Default admin access

# Seeded by `rbac-go seed` (permissionCatalog), all cost-management so the
# load profile's application=cost-management filter returns them.
PERMISSION_POOL = [
    "cost-management:aws.account:read",
    "cost-management:openshift.cluster:read",
    "cost-management:azure.subscription_guid:read",
    "cost-management:gcp.account:read",
    "cost-management:openshift.project:read",
    "cost-management:openshift.node:read",
]

Shape = collections.namedtuple("Shape", "orgs groups principals admin_fraction org_base",
                               defaults=(0.5, ORG_BASE))

_KIND_PRINCIPAL, _KIND_GROUP, _KIND_POLICY, _KIND_ROLE = 1, 2, 3, 4


def org_id(org_index, org_base=ORG_BASE):
    return str(org_base + org_index)


def username(oid, i):
    return f"loaduser-{oid}-{i}".lower()


def _fraction(value):
    return Fraction(str(value)).limit_denominator(1000)


def is_admin(i, fraction):
    """Even spread: floor((i+1)*f) > floor(i*f) puts exactly floor(n*f) admins
    among any n consecutive principals starting at 0."""
    f = _fraction(fraction)
    return int((i + 1) * f) > int(i * f)


def is_active(ordinal):
    """Exactly one inactive principal per INACTIVE_PERIOD, at a position that
    walks through the block so inactive users are not all admins (or all not)."""
    return ordinal % INACTIVE_PERIOD != (INACTIVE_PERIOD - 1) - (ordinal // INACTIVE_PERIOD) % 10


def org_permissions(org_index):
    n = len(PERMISSION_POOL)
    return [PERMISSION_POOL[(org_index + k) % n] for k in range(ACCESS_PER_ROLE)]


def identities(shape):
    """Yield (org_index, i, org_id, username, is_org_admin, is_active) in load order."""
    for oi in range(shape.orgs):
        oid = org_id(oi, shape.org_base)
        for i in range(shape.principals):
            yield (oi, i, oid, username(oid, i), is_admin(i, shape.admin_fraction),
                   is_active(oi * shape.principals + i))


def _canonical_rds(entries):
    """resourceDefinitions from an API response as a sorted tuple of canonical
    filter strings, so records compare independent of ordering."""
    return tuple(sorted(json.dumps(e.get("attributeFilter"), sort_keys=True, separators=(",", ":"))
                        for e in entries))


def expected_access(org_index, i, shape):
    """The full GET /access/?application=cost-management records for principal
    i of an org: permission -> canonical resourceDefinitions ({} when
    inactive). The first org permission carries the org's attributeFilter; the
    admin-default permission carries none. Orgs six apart share permission
    strings but not filters, so a foreign filter is detectable."""
    if not is_active(org_index * shape.principals + i):
        return {}
    oid = org_id(org_index, shape.org_base)
    canonical = json.dumps(_attribute_filter(org_index, oid), sort_keys=True, separators=(",", ":"))
    out = {}
    for k, perm in enumerate(org_permissions(org_index)):
        out[perm] = (canonical,) if k == 0 else ()
    if is_admin(i, shape.admin_fraction):
        out[ADMIN_DEFAULT_PERMISSION] = ()
    return out


def _uuid(kind, n):
    return str(uuid.UUID(int=(kind << 80) | n, version=4))


def _q(value):
    return "'" + str(value).replace("'", "''") + "'"


def _attribute_filter(org_index, oid):
    resource = org_permissions(org_index)[0].split(":")[1]
    if org_index % 2:
        return {"key": resource, "operation": "equal", "value": f"{oid}-a"}
    return {"key": resource, "operation": "in", "value": [f"{oid}-a", f"{oid}-b"]}


def statements(shape):
    """Yield one plain INSERT per row, in dependency order. Foreign keys are
    resolved with scalar subselects on unique columns (org_id, uuid,
    permission), so no sequence values are assumed or consumed."""
    for oi in range(shape.orgs):
        oid = org_id(oi, shape.org_base)
        tenant = f"(SELECT id FROM tenants WHERE org_id={_q(oid)})"
        yield (f"INSERT INTO tenants(org_id, tenant_name, account_id, ready) "
               f"VALUES({_q(oid)}, {_q('acct' + oid)}, {_q(oid)}, 1)")

        role_uuid = _uuid(_KIND_ROLE, oi)
        role = f"(SELECT id FROM roles WHERE uuid={_q(role_uuid)})"
        yield (f"INSERT INTO roles(uuid, name, display_name, description, system, platform_default, "
               f"admin_default, created, modified, tenant_id) VALUES({_q(role_uuid)}, {_q('loadrole-' + oid)}, "
               f"{_q('Load role ' + oid)}, 'load-test fixture role', 0, 0, 0, {_q(TIMESTAMP)}, {_q(TIMESTAMP)}, {tenant})")
        for k, perm in enumerate(org_permissions(oi)):
            permission = f"(SELECT id FROM permissions WHERE permission={_q(perm)})"
            yield (f"INSERT INTO access(role_id, permission_id, tenant_id) "
                   f"VALUES({role}, {permission}, {tenant})")
            if k == 0:
                access = (f"(SELECT a.id FROM access a JOIN permissions p ON p.id = a.permission_id "
                          f"WHERE a.role_id = {role} AND p.permission = {_q(perm)})")
                blob = json.dumps(_attribute_filter(oi, oid), separators=(",", ":"))
                yield (f"INSERT INTO resource_definitions(access_id, attribute_filter, tenant_id) "
                       f"VALUES({access}, {_q(blob)}, {tenant})")

        for j in range(shape.groups):
            n = oi * shape.groups + j
            group_uuid, policy_uuid = _uuid(_KIND_GROUP, n), _uuid(_KIND_POLICY, n)
            group = f"(SELECT id FROM groups WHERE uuid={_q(group_uuid)})"
            policy = f"(SELECT id FROM policies WHERE uuid={_q(policy_uuid)})"
            yield (f"INSERT INTO groups(uuid, name, description, platform_default, system, admin_default, "
                   f"created, modified, tenant_id) VALUES({_q(group_uuid)}, {_q(f'loadgroup-{oid}-{j}')}, "
                   f"'load-test fixture group', 0, 0, 0, {_q(TIMESTAMP)}, {_q(TIMESTAMP)}, {tenant})")
            yield (f"INSERT INTO policies(uuid, name, group_id, system, tenant_id) "
                   f"VALUES({_q(policy_uuid)}, {_q(f'loadpolicy-{oid}-{j}')}, {group}, 0, {tenant})")
            yield f"INSERT INTO policy_roles(policy_id, role_id) VALUES({policy}, {role})"

        for i in range(shape.principals):
            ordinal = oi * shape.principals + i
            name = username(oid, i)
            principal_uuid = _uuid(_KIND_PRINCIPAL, ordinal)
            principal = f"(SELECT id FROM principals WHERE uuid={_q(principal_uuid)})"
            yield (f"INSERT INTO principals(uuid, username, type, email, is_org_admin, is_active, "
                   f"cross_account, tenant_id) VALUES({_q(principal_uuid)}, {_q(name)}, 'user', "
                   f"{_q(name + '@example.com')}, {int(is_admin(i, shape.admin_fraction))}, "
                   f"{int(is_active(ordinal))}, 0, {tenant})")
            group_uuid = _uuid(_KIND_GROUP, oi * shape.groups + (i % shape.groups))
            yield (f"INSERT INTO group_principals(group_id, principal_id) "
                   f"VALUES((SELECT id FROM groups WHERE uuid={_q(group_uuid)}), {principal})")


def render(shape):
    """The whole fixture as one transaction."""
    return "BEGIN;\n" + "".join(s + ";\n" for s in statements(shape)) + "COMMIT;\n"


def _identity_header(oid, name, admin):
    payload = {
        "org_id": oid,
        "identity": {
            "account_number": "1111111", "org_id": oid, "type": "User",
            "user": {"username": name, "email": f"{name}@example.com", "is_org_admin": admin},
        },
    }
    return base64.b64encode(json.dumps(payload).encode()).decode()


def _sample_indexes(shape, sample):
    """Evenly strided identity indexes, plus a few inactive principals so the
    empty-access invariant is always part of the sample."""
    total = shape.orgs * shape.principals
    effective = min(sample, total)  # a population smaller than the sample is checked in full
    picks = {int(k * total / effective) for k in range(effective)}
    inactive = [n for n in range(total) if not is_active(n)]
    picks.update(inactive[:5])
    return sorted(picks)


def verify(base_url, api_prefix, shape, sample, application="cost-management", timeout=30):
    """GET /access/ for a spread of identities and compare each answer with the
    fixture model, permission and resourceDefinitions alike. Returns a list of
    problem strings (empty means isolation and grants are exactly as designed)."""
    if application != "cost-management":
        raise ValueError("application must be cost-management: the fixture's grants and the "
                         "admin-default model are cost-management only")
    if sample < 1:
        raise ValueError("sample must be at least 1")
    ids = list(identities(shape))
    problems = []
    for n in _sample_indexes(shape, sample):
        oi, i, oid, name, admin, _ = ids[n]
        query = urllib.parse.urlencode({"application": application, "limit": 1000})
        req = urllib.request.Request(f"{base_url}{api_prefix}/access/?{query}",
                                     headers={"X-Rh-Identity": _identity_header(oid, name, admin)})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                got = {e["permission"]: _canonical_rds(e.get("resourceDefinitions") or [])
                       for e in json.load(resp)["data"]}
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            problems.append(f"{name}: request failed: {exc}")
            continue
        want = expected_access(oi, i, shape)
        if got != want:
            problems.append(f"{name}: expected {want}, got {got}")
    return problems


def _add_shape_args(ap):
    ap.add_argument("--orgs", type=int, default=1000)
    ap.add_argument("--groups", type=int, default=10, help="groups per org")
    ap.add_argument("--principals", type=int, default=10, help="principals per org")
    ap.add_argument("--admin-fraction", type=float, default=0.5)
    ap.add_argument("--org-base", type=int, default=ORG_BASE)


def _shape(args):
    if args.groups < 1 or args.principals < 1 or args.orgs < 1:
        sys.exit("--orgs, --groups and --principals must be at least 1")
    if not 0 <= args.admin_fraction <= 1:
        sys.exit("--admin-fraction must be between 0 and 1")
    return Shape(args.orgs, args.groups, args.principals, args.admin_fraction, args.org_base)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sql = sub.add_parser("sql", help="print the fixture as one SQL transaction")
    _add_shape_args(sql)
    ver = sub.add_parser("verify", help="check sampled identities against the fixture model")
    _add_shape_args(ver)
    ver.add_argument("--base-url", required=True)
    ver.add_argument("--api-prefix", default="/api/rbac/v1")
    ver.add_argument("--application", default="cost-management")
    ver.add_argument("--sample", type=int, default=200, help="identities to check")
    args = ap.parse_args(argv)
    shape = _shape(args)

    if args.command == "sql":
        sys.stdout.write(render(shape))
        return 0
    try:
        problems = verify(args.base_url, args.api_prefix, shape, args.sample, args.application)
    except ValueError as exc:
        sys.exit(str(exc))
    checked = len(_sample_indexes(shape, args.sample))
    if problems:
        print(f"FAIL: {len(problems)} of {checked} sampled identities did not match", file=sys.stderr)
        for p in problems[:10]:
            print("  " + p, file=sys.stderr)
        return 1
    print(f"ok: {checked} sampled identities across {shape.orgs} orgs saw exactly their own org's grants "
          f"(admins +{ADMIN_DEFAULT_PERMISSION}, inactive principals empty)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
