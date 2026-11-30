#!/usr/bin/env python3
"""Deterministic tests for the load harness error taxonomy (COST-8624).

Stdlib only: a stub http.server plays the service and misbehaves on demand, and
loadtest.py / report.py are exercised exactly as the stage scripts use them.

  python3 scripts/loadtest/test_loadtest.py
"""

import base64
import http.server
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
LOADTEST = os.path.join(HERE, "loadtest.py")
sys.path.insert(0, HERE)

import go_fixture  # noqa: E402
import loadtest  # noqa: E402
import report  # noqa: E402

KINDS = ("timeout", "connection_error", "http_4xx", "http_5xx", "client_exception")
TIMEOUT_S = 0.5


class Stub(http.server.ThreadingHTTPServer):
    """Stub service. `modes` is a cycle of behaviours picked per request by a
    global counter, so the mix is deterministic regardless of thread timing."""

    daemon_threads = True

    def __init__(self, modes):
        super().__init__(("127.0.0.1", 0), StubHandler)
        self.modes = modes
        self.counter = 0
        self.lock = threading.Lock()
        self.identities = []  # decoded X-Rh-Identity of every request, in arrival order

    def next_mode(self):
        with self.lock:
            mode = self.modes[self.counter % len(self.modes)]
            self.counter += 1
        return mode


class StubHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, code, body=b"[]"):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.headers.get("X-Rh-Identity")
        if raw:
            with self.server.lock:
                self.server.identities.append(json.loads(base64.b64decode(raw)))
        mode = self.server.next_mode()
        if mode == "sleep":
            # Stall well past the client's --timeout, then give up quietly.
            threading.Event().wait(TIMEOUT_S * 3)
            self.close_connection = True
        elif mode == "headers_then_stall":
            # Headers arrive, then the body never does: the client must keep
            # the received status even though the body read times out.
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "1")
            self.end_headers()
            threading.Event().wait(TIMEOUT_S * 3)
            self.close_connection = True
        elif mode == "close":
            # Abrupt close: no status line at all.
            self.close_connection = True
        elif mode == "garbage":
            self.wfile.write(b"this is not http\r\n\r\n")
            self.close_connection = True
        else:
            self.reply(int(mode))


class StubRunner:
    def run_loadtest(self, modes, requests=10, extra=None, with_stub=False):
        """Run loadtest.py against a stub with the given mode cycle; return the saved JSON
        (and the stub when with_stub is set, to inspect what it received)."""
        stub = Stub(modes)
        thread = threading.Thread(target=stub.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(stub.server_close)
        self.addCleanup(stub.shutdown)
        out = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
        out.close()
        self.addCleanup(os.unlink, out.name)
        proc = subprocess.run(
            [
                sys.executable, LOADTEST,
                "--base-url", f"http://127.0.0.1:{stub.server_address[1]}",
                *(extra if extra is not None else ["--org", "100001", "--users", "u"]),
                "--timeout", str(TIMEOUT_S), "--warmup", "0",
                "--requests", str(requests), "--concurrency", "2",
                "--save", out.name,
            ],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out.name) as f:
            result = json.load(f)
        return (result, stub) if with_stub else result


class LoadtestHarness(StubRunner, unittest.TestCase):
    def assert_consistent(self, result):
        """errors stays the grand total and equals the per-kind sum.

        A failed request can have a status without an http_* kind (headers
        arrived, then the body read failed), so the status total only has to
        stay within the error total.
        """
        self.assertEqual(set(result["errors_by_kind"]), set(KINDS))
        self.assertEqual(result["errors"], sum(result["errors_by_kind"].values()))
        self.assertLessEqual(sum(result["errors_by_status"].values()), result["errors"])

    def test_healthy_run_has_empty_breakdown(self):
        result = self.run_loadtest(["200"])
        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["requests"], 10)
        self.assertEqual(result["errors_by_status"], {})
        self.assertEqual(result["errors_by_kind"], {k: 0 for k in KINDS})

    def test_http_statuses_are_labelled(self):
        # 10 measured requests over a 5-cycle: each mode exactly twice (the
        # single priming request advances the cycle by one, so the offset
        # does not change the counts).
        result = self.run_loadtest(["500", "503", "429", "500", "503"])
        self.assertEqual(result["errors_by_status"], {"500": 4, "503": 4, "429": 2})
        self.assertEqual(
            result["errors_by_kind"],
            {"timeout": 0, "connection_error": 0, "http_4xx": 2, "http_5xx": 8, "client_exception": 0},
        )
        self.assertEqual(result["errors"], 10)
        self.assert_consistent(result)

    def test_stall_is_labelled_timeout(self):
        # The LOADTEST Finding 3 shape: the server stalls, the client gives up
        # at --timeout, and the run says "timeout" instead of an anonymous error.
        result = self.run_loadtest(["sleep"], requests=4)
        self.assertEqual(result["errors_by_kind"]["timeout"], 4)
        self.assertEqual(result["errors_by_status"], {})
        self.assertEqual(result["errors"], 4)
        self.assert_consistent(result)

    def test_body_read_timeout_keeps_status(self):
        # Headers say 503, then the body never arrives: the status must be
        # recorded and the kind must stay `timeout`, not `http_5xx`.
        result = self.run_loadtest(["headers_then_stall"], requests=4)
        self.assertEqual(result["errors_by_status"], {"503": 4})
        self.assertEqual(result["errors_by_kind"]["timeout"], 4)
        self.assertEqual(result["errors_by_kind"]["http_5xx"], 0)
        self.assertEqual(result["errors"], 4)
        self.assert_consistent(result)

    def test_abrupt_close_is_connection_error(self):
        result = self.run_loadtest(["close"], requests=4)
        self.assertEqual(result["errors_by_kind"]["connection_error"], 4)
        self.assertEqual(result["errors_by_status"], {})
        self.assert_consistent(result)

    def test_protocol_garbage_is_client_exception(self):
        result = self.run_loadtest(["garbage"], requests=4)
        self.assertEqual(result["errors_by_kind"]["client_exception"], 4)
        self.assertEqual(result["errors"], 4)
        self.assert_consistent(result)

    def test_error_taxonomy_mixed(self):
        # TestErrorTaxonomy: every kind in one run. 10 measured requests over a
        # 5-cycle -> two of each mode.
        result = self.run_loadtest(["500", "503", "429", "sleep", "close"])
        self.assertEqual(result["errors_by_status"], {"500": 2, "503": 2, "429": 2})
        self.assertEqual(
            result["errors_by_kind"],
            {"timeout": 2, "connection_error": 2, "http_4xx": 2, "http_5xx": 4, "client_exception": 0},
        )
        self.assertEqual(result["errors"], 10)
        self.assert_consistent(result)


class ReportBreakdown(unittest.TestCase):
    def write_runs(self, directory, label, results):
        for i, r in enumerate(results, 1):
            with open(os.path.join(directory, f"{label}-{i}.json"), "w") as f:
                json.dump(r, f)

    def base(self, **extra):
        r = {
            "endpoint": "/x", "users": 1, "concurrency": 2, "requests": 8, "errors": 0,
            "elapsed_s": 1.0, "rps": 8, "mean_ms": 1, "p50_ms": 1, "p95_ms": 2, "p99_ms": 3, "max_ms": 4,
        }
        r.update(extra)
        return r

    def test_summary_and_markdown_surface_breakdown(self):
        with tempfile.TemporaryDirectory() as d:
            self.write_runs(d, "go", [
                self.base(errors=3, errors_by_status={"500": 2, "503": 1},
                          errors_by_kind={"timeout": 0, "connection_error": 0, "http_4xx": 0,
                                          "http_5xx": 3, "client_exception": 0}),
                self.base(errors=2, errors_by_status={},
                          errors_by_kind={"timeout": 2, "connection_error": 0, "http_4xx": 0,
                                          "http_5xx": 0, "client_exception": 0}),
            ])
            runs = report.load_runs(d, "go")
            summary = report.summarise(runs)
            self.assertEqual(summary["errors"], 5)
            self.assertEqual(summary["errors_by_status"], {"500": 2, "503": 1})
            self.assertEqual(summary["errors_by_kind"]["timeout"], 2)
            self.assertEqual(summary["errors_by_kind"]["http_5xx"], 3)
            md = report.markdown([{"title": "rbac-go", "runs": runs, "summary": summary}])
            for needle in ("timeout", "http_5xx", "500", "503"):
                self.assertIn(needle, md)

    def test_intro_is_placed_above_the_tables_and_default_is_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            self.write_runs(d, "go", [self.base()])
            runs = report.load_runs(d, "go")
            rows = [{"title": "x", "runs": runs, "summary": report.summarise(runs)}]
            plain = report.markdown(rows)
            self.assertTrue(plain.startswith("| System |"))  # existing reports keep their layout
            with_intro = report.markdown(rows, intro="## Same-host comparison\n\ntext\n")
            self.assertTrue(with_intro.startswith("## Same-host comparison"))
            self.assertTrue(with_intro.endswith(plain))

    def test_old_results_without_breakdown_still_summarise(self):
        # results/baseline/*.json predates the taxonomy and must keep working.
        with tempfile.TemporaryDirectory() as d:
            self.write_runs(d, "go", [self.base(errors=0)])
            runs = report.load_runs(d, "go")
            summary = report.summarise(runs)
            self.assertEqual(summary["errors"], 0)
            self.assertEqual(summary["errors_by_status"], {})
            self.assertEqual(summary["errors_by_kind"], {k: 0 for k in KINDS})
            report.markdown([{"title": "old", "runs": runs, "summary": summary}])


def decode(header):
    return json.loads(base64.b64decode(header))


class TestMultiOrgHeaders(unittest.TestCase):
    """Per-user org_id + is_org_admin identities (COST-8626 multi-org mode)."""

    def headers(self, orgs=3, users=4, fraction=0.5, base=100001):
        return loadtest.multi_org_headers(orgs, users, fraction, base)

    def test_one_header_per_user_with_own_org(self):
        decoded = [decode(h) for h in self.headers()]
        self.assertEqual(len(decoded), 12)
        orgs = [d["identity"]["org_id"] for d in decoded]
        self.assertEqual(orgs, [str(100001 + o) for o in range(3) for _ in range(4)])
        for d in decoded:
            self.assertEqual(d["org_id"], d["identity"]["org_id"])

    def test_usernames_follow_loaduser_org_index_and_are_lowercase(self):
        decoded = [decode(h) for h in self.headers()]
        names = [d["identity"]["user"]["username"] for d in decoded]
        self.assertEqual(names[:5], [
            "loaduser-100001-0", "loaduser-100001-1", "loaduser-100001-2",
            "loaduser-100001-3", "loaduser-100002-0",
        ])
        for name in names:
            self.assertEqual(name, name.lower())
        self.assertEqual(len(set(names)), 12)

    def test_half_are_org_admin_deterministically(self):
        decoded = [decode(h) for h in self.headers()]
        admins = [d["identity"]["user"]["is_org_admin"] for d in decoded]
        self.assertEqual(sum(admins), 6)
        # exactly half within every org, not just overall
        for o in range(3):
            self.assertEqual(sum(admins[o * 4:(o + 1) * 4]), 2)
        self.assertEqual(self.headers(), self.headers())  # no randomness

    def test_admin_fraction_extremes_and_odd_sizes(self):
        none = [decode(h)["identity"]["user"]["is_org_admin"] for h in self.headers(fraction=0)]
        allof = [decode(h)["identity"]["user"]["is_org_admin"] for h in self.headers(fraction=1)]
        self.assertEqual(sum(none), 0)
        self.assertEqual(sum(allof), 12)
        # 10 principals/org at 50% is the stage shape: 5 admins per org
        stage = [decode(h)["identity"]["user"]["is_org_admin"] for h in self.headers(orgs=2, users=10)]
        self.assertEqual(sum(stage), 10)


class TestMultiOrgCli(StubRunner, unittest.TestCase):
    def test_cli_multi_org_mode_sends_every_identity(self):
        # End to end: the prime pass walks every identity once; all must be answered.
        result, stub = self.run_loadtest(
            ["200"], requests=20, with_stub=True,
            extra=["--orgs", "3", "--users-per-org", "4", "--admin-fraction", "0.5",
                   "--org-base", "100001"],
        )
        self.assertEqual(result["users"], 12)
        self.assertEqual(result["errors"], 0)
        self.assertEqual(result["prime_errors"], 0)
        prime = stub.identities[:12]
        self.assertEqual(
            [i["identity"]["user"]["username"] for i in prime],
            [f"loaduser-{100001 + o}-{i}" for o in range(3) for i in range(4)],
        )
        self.assertEqual(sum(i["identity"]["user"]["is_org_admin"] for i in prime), 6)


class TestPrimePass(StubRunner, unittest.TestCase):
    """The sequential prime pass is the multi-org correctness sweep, so its
    failures must be visible instead of dropped."""

    def test_healthy_prime_reports_zero(self):
        self.assertEqual(self.run_loadtest(["200"])["prime_errors"], 0)

    def test_failing_prime_is_recorded(self):
        result = self.run_loadtest(["503"], requests=4)
        self.assertEqual(result["prime_errors"], 1)  # one user -> one prime request


REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
STORE_GO = os.path.join(REPO, "internal", "store", "store.go")


def schema_ddl():
    """The portable DDL the real service migrates, read from store.go so the
    fixture is checked against the actual tables."""
    with open(STORE_GO) as f:
        src = f.read()
    body = src.split("const Schema = schemaVersionTable + `", 1)[1].split("`", 1)[0]
    return body


def seeded_db(shape):
    """In-memory SQLite with the schema, the bits `rbac-go seed` provides that
    the fixture references (public tenant, permission catalog, Default admin
    access), and the generated fixture loaded on top."""
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(schema_ddl())
    db.execute("INSERT INTO tenants(org_id, tenant_name, ready) VALUES('public','public',1)")
    pub = db.execute("SELECT id FROM tenants WHERE org_id='public'").fetchone()[0]
    for perm in [*go_fixture.PERMISSION_POOL, "cost-management:*:*"]:
        app, res, verb = perm.split(":")
        db.execute("INSERT INTO permissions(application, resource_type, verb, permission, tenant_id) "
                   "VALUES(?,?,?,?,?)", (app, res, verb, perm, pub))
    db.execute("INSERT INTO roles(uuid, name, system, admin_default, tenant_id) "
               "VALUES('r-pub','Cost Administrator',1,1,?)", (pub,))
    db.execute("INSERT INTO groups(uuid, name, system, admin_default, tenant_id) "
               "VALUES('g-pub','Default admin access',1,1,?)", (pub,))
    db.execute("INSERT INTO policies(uuid, name, group_id, system, tenant_id) "
               "VALUES('p-pub','Default admin access',(SELECT id FROM groups WHERE uuid='g-pub'),1,?)", (pub,))
    db.execute("INSERT INTO policy_roles(policy_id, role_id) VALUES("
               "(SELECT id FROM policies WHERE uuid='p-pub'),(SELECT id FROM roles WHERE uuid='r-pub'))")
    db.execute("INSERT INTO access(role_id, permission_id, tenant_id) VALUES("
               "(SELECT id FROM roles WHERE uuid='r-pub'),"
               "(SELECT id FROM permissions WHERE permission='cost-management:*:*'),?)", (pub,))
    for statement in go_fixture.statements(shape):
        db.execute(statement)
    db.commit()
    return db


# The join under test, copied from internal/access/access.go Query (admin variant).
ACCESS_SQL = """
SELECT DISTINCT p.permission, rd.attribute_filter
FROM tenants t
JOIN principals pr ON pr.tenant_id = t.id
LEFT JOIN group_principals gp ON gp.principal_id = pr.id
JOIN groups g ON (
    g.id = gp.group_id AND g.tenant_id = t.id
    OR (g.platform_default = 1 AND g.admin_default = 0 AND g.tenant_id IN (
        t.id, (SELECT id FROM tenants WHERE tenant_name = 'public')))%s
)
JOIN policies pol ON pol.group_id = g.id
JOIN policy_roles prl ON prl.policy_id = pol.id
JOIN roles r ON r.id = prl.role_id
JOIN access a ON a.role_id = r.id
JOIN permissions p ON p.id = a.permission_id
LEFT JOIN resource_definitions rd ON rd.access_id = a.id
WHERE t.org_id = ? AND pr.username = ? AND pr.is_active = 1
"""
ADMIN_CLAUSE = """ OR (g.admin_default = 1 AND g.tenant_id IN (
        t.id, (SELECT id FROM tenants WHERE tenant_name = 'public')))"""


class TestFixtureRowCounts(unittest.TestCase):
    SHAPE = go_fixture.Shape(orgs=2, groups=3, principals=3)

    @classmethod
    def setUpClass(cls):
        cls.db = seeded_db(cls.SHAPE)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def count(self, table):
        return self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def test_designed_row_counts(self):
        # +1 tenant: the public tenant `rbac-go seed` creates.
        self.assertEqual(self.count("tenants"), 2 + 1)
        self.assertEqual(self.count("principals"), 6)
        self.assertEqual(self.count("groups"), 6 + 1)  # +Default admin access
        self.assertEqual(self.count("group_principals"), 6)  # each principal in exactly one group
        self.assertEqual(self.count("policies"), 6 + 1)
        self.assertEqual(self.count("roles"), 2 + 1)  # one per org
        self.assertEqual(self.count("policy_roles"), 6 + 1)
        self.assertEqual(self.count("access"), 2 * go_fixture.ACCESS_PER_ROLE + 1)
        self.assertEqual(self.count("resource_definitions"), 2)  # 1 of 3 access rows per role

    def test_uuids_are_v4_shaped_and_unique(self):
        for table in ("principals", "groups", "policies", "roles"):
            uuids = [r[0] for r in self.db.execute(f"SELECT uuid FROM {table} WHERE uuid NOT LIKE '%-pub'")]
            self.assertEqual(len(set(uuids)), len(uuids))
            for value in uuids:
                parsed = uuid.UUID(value)
                self.assertEqual(str(parsed), value)
                self.assertEqual(parsed.version, 4)
                self.assertEqual(parsed.variant, uuid.RFC_4122)

    def test_usernames_lowercase_and_unique(self):
        names = [r[0] for r in self.db.execute("SELECT username FROM principals")]
        self.assertEqual(len(set(names)), 6)
        for name in names:
            self.assertRegex(name, r"^loaduser-\d+-\d+$")

    def test_attribute_filters_are_valid_json(self):
        rows = self.db.execute("SELECT attribute_filter FROM resource_definitions").fetchall()
        self.assertTrue(rows)
        for (raw,) in rows:
            blob = json.loads(raw)
            self.assertEqual(set(blob), {"key", "operation", "value"})
            self.assertIn(blob["operation"], ("equal", "in"))

    def test_generation_is_deterministic(self):
        self.assertEqual(list(go_fixture.statements(self.SHAPE)), list(go_fixture.statements(self.SHAPE)))

    def test_db_admin_column_matches_identity_headers(self):
        # The access path reads the header, the principals API reads the column.
        headers = {
            (d["identity"]["org_id"], d["identity"]["user"]["username"]): d["identity"]["user"]["is_org_admin"]
            for d in map(decode, loadtest.multi_org_headers(2, 3, 0.5, go_fixture.ORG_BASE))
        }
        rows = self.db.execute(
            "SELECT t.org_id, pr.username, pr.is_org_admin FROM principals pr JOIN tenants t ON t.id = pr.tenant_id"
        ).fetchall()
        self.assertEqual(len(rows), 6)
        for org, name, column in rows:
            self.assertEqual(bool(column), headers[(org, name)])

    def test_every_row_stays_inside_its_own_tenant(self):
        # Tenant-scoped by construction: a join through any link must not cross orgs.
        crossings = {
            "group_principals": "SELECT COUNT(*) FROM group_principals gp "
                                "JOIN groups g ON g.id=gp.group_id JOIN principals p ON p.id=gp.principal_id "
                                "WHERE g.tenant_id <> p.tenant_id",
            "policies": "SELECT COUNT(*) FROM policies pol JOIN groups g ON g.id=pol.group_id "
                        "WHERE pol.tenant_id <> g.tenant_id",
            "policy_roles": "SELECT COUNT(*) FROM policy_roles pr JOIN policies pol ON pol.id=pr.policy_id "
                            "JOIN roles r ON r.id=pr.role_id WHERE pol.tenant_id <> r.tenant_id",
            "access": "SELECT COUNT(*) FROM access a JOIN roles r ON r.id=a.role_id WHERE a.tenant_id <> r.tenant_id",
            "resource_definitions": "SELECT COUNT(*) FROM resource_definitions rd JOIN access a ON a.id=rd.access_id "
                                    "WHERE rd.tenant_id <> a.tenant_id",
        }
        for name, sql in crossings.items():
            self.assertEqual(self.db.execute(sql).fetchone()[0], 0, name)

    def test_access_query_returns_exactly_the_expected_access(self):
        # Runs the real join (copied from access.go) for every identity, so a
        # leak between orgs, a missing grant, a wrong admin split or a foreign
        # resource filter fails here.
        for oi, i, org, name, admin, active in go_fixture.identities(self.SHAPE):
            sql = ACCESS_SQL % (ADMIN_CLAUSE if admin else "")
            got = {}
            for perm, raw in self.db.execute(sql, (org, name)).fetchall():
                filters = got.setdefault(perm, set())
                if raw and raw != "{}":  # access.go treats NULL and {} as no restriction
                    filters.add(json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")))
            got = {perm: tuple(sorted(filters)) for perm, filters in got.items()}
            want = go_fixture.expected_access(oi, i, self.SHAPE)
            self.assertEqual(got, want, name)
        # orgs differ, so the permission part of the check can detect a leak
        self.assertNotEqual(go_fixture.org_permissions(0), go_fixture.org_permissions(1))
        # orgs six apart share permission strings but not attribute filters,
        # so the resource-definition part can detect a leak on its own
        self.assertEqual(go_fixture.org_permissions(0), go_fixture.org_permissions(6))


class TestFixtureFractions(unittest.TestCase):
    def test_inactive_is_two_percent_and_spread(self):
        shape = go_fixture.Shape(orgs=10, groups=1, principals=10)
        ids = list(go_fixture.identities(shape))
        inactive = [x for x in ids if not x[5]]
        self.assertEqual(len(ids), 100)
        self.assertEqual(len(inactive), 2)
        # not all on the same side of the admin split
        shape = go_fixture.Shape(orgs=100, groups=1, principals=10)
        inactive = [x for x in go_fixture.identities(shape) if not x[5]]
        self.assertEqual(len(inactive), 20)
        self.assertEqual({x[4] for x in inactive}, {True, False})

    def test_inactive_rows_are_written_with_is_active_zero(self):
        shape = go_fixture.Shape(orgs=10, groups=1, principals=10)
        db = seeded_db(shape)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM principals WHERE is_active=0").fetchone()[0], 2)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM principals WHERE is_active=1").fetchone()[0], 98)

    def test_admin_split_is_half_in_the_database(self):
        shape = go_fixture.Shape(orgs=4, groups=2, principals=10)
        db = seeded_db(shape)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM principals WHERE is_org_admin=1").fetchone()[0], 20)

    def test_resource_definitions_are_about_thirty_percent_of_access_rows(self):
        shape = go_fixture.Shape(orgs=30, groups=1, principals=1)
        db = seeded_db(shape)
        self.addCleanup(db.close)
        access = db.execute("SELECT COUNT(*) FROM access WHERE tenant_id <> "
                            "(SELECT id FROM tenants WHERE org_id='public')").fetchone()[0]
        rds = db.execute("SELECT COUNT(*) FROM resource_definitions").fetchone()[0]
        self.assertEqual(access, 90)
        self.assertAlmostEqual(rds / access, 0.30, delta=0.05)

    def test_sql_is_plain_portable_insert(self):
        shape = go_fixture.Shape(orgs=2, groups=2, principals=2)
        text = go_fixture.render(shape)
        self.assertTrue(text.startswith("BEGIN;"))
        self.assertTrue(text.rstrip().endswith("COMMIT;"))
        for statement in go_fixture.statements(shape):
            self.assertTrue(statement.startswith("INSERT INTO "), statement)
            for banned in ("RETURNING", "DISTINCT ON", "ILIKE", "ON CONFLICT", "gen_random_uuid", "::"):
                self.assertNotIn(banned, statement)


class StubAccessHandler(http.server.BaseHTTPRequestHandler):
    """Plays rbac-mini for go_fixture.verify: answers each identity from the
    fixture model (permissions and resourceDefinitions), optionally leaking
    another org's grants or resource filters."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        ident = json.loads(base64.b64decode(self.headers["X-Rh-Identity"]))["identity"]
        org, name = ident["org_id"], ident["user"]["username"]
        oi = int(org) - go_fixture.ORG_BASE
        i = int(name.rsplit("-", 1)[1])
        access = go_fixture.expected_access(oi, i, self.server.shape)
        if self.server.leak and oi == 0:
            # distinct permission strings from a foreign org
            for perm, rds in go_fixture.expected_access(1, i, self.server.shape).items():
                access.setdefault(perm, rds)
        if self.server.filter_leak and oi == 0:
            # org 6 shares org 0's permission strings; swap in its resource
            # filters so only the full-record comparison can catch it
            foreign = go_fixture.expected_access(6, i, self.server.shape)
            access = {perm: foreign.get(perm, rds) for perm, rds in access.items()}
        data = [{"permission": perm,
                 "resourceDefinitions": [{"attributeFilter": json.loads(f)} for f in rds]}
                for perm, rds in sorted(access.items())]
        body = json.dumps({"data": data}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestVerifySample(unittest.TestCase):
    SHAPE = go_fixture.Shape(orgs=5, groups=2, principals=10)

    def serve(self, shape=None, leak=False, filter_leak=False):
        stub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StubAccessHandler)
        stub.shape = shape or self.SHAPE
        stub.leak, stub.filter_leak, stub.daemon_threads = leak, filter_leak, True
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        self.addCleanup(stub.server_close)
        self.addCleanup(stub.shutdown)
        return f"http://127.0.0.1:{stub.server_address[1]}"

    def test_correct_service_passes(self):
        url = self.serve(leak=False)
        problems = go_fixture.verify(url, "/api/rbac/v1", self.SHAPE, sample=50, application="cost-management")
        self.assertEqual(problems, [])

    def test_cross_org_leak_is_reported(self):
        url = self.serve(leak=True)
        problems = go_fixture.verify(url, "/api/rbac/v1", self.SHAPE, sample=50, application="cost-management")
        self.assertTrue(problems)
        self.assertIn("loaduser-100001-", problems[0])

    def test_foreign_resource_filter_is_reported(self):
        # Same permission strings, another org's attributeFilter values: only
        # the full-record comparison catches it (orgs six apart share strings).
        shape = go_fixture.Shape(orgs=7, groups=1, principals=10)
        url = self.serve(shape=shape, filter_leak=True)
        problems = go_fixture.verify(url, "/api/rbac/v1", shape, sample=70, application="cost-management")
        self.assertTrue(problems)
        self.assertTrue(any("loaduser-100001-" in p for p in problems))

    def test_application_other_than_cost_management_is_rejected(self):
        # The model (fixture grants + admin default) is cost-management only;
        # a sources check would compare against the wrong expectations.
        with self.assertRaises(ValueError):
            go_fixture.verify("http://127.0.0.1:1", "/api/rbac/v1", self.SHAPE,
                              sample=10, application="sources")


class TestSampleIndexes(unittest.TestCase):
    def test_population_smaller_than_sample_checks_every_identity(self):
        shape = go_fixture.Shape(orgs=1, groups=1, principals=10)
        self.assertEqual(go_fixture._sample_indexes(shape, 200), list(range(10)))

    def test_sample_spread_is_even(self):
        shape = go_fixture.Shape(orgs=1, groups=1, principals=10)
        self.assertEqual(go_fixture._sample_indexes(shape, 5), [0, 2, 4, 6, 8])


class TestStageNameGuard(unittest.TestCase):
    def test_stage_must_be_a_plain_name(self):
        # STAGE=./baseline or ../baseline must not redirect RESULTS_DIR (and
        # measure_config's cleanup) into another stage's committed results;
        # results/baseline/ is never rewritten.
        env_sh = os.path.join(HERE, "env.sh")
        for bad in ("./baseline", "../baseline", "foo/bar", "."):
            proc = subprocess.run(["bash", "-c", f"source '{env_sh}'"],
                                  env={**os.environ, "STAGE": bad},
                                  capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0, bad)
            self.assertIn("plain directory name", proc.stderr)
        proc = subprocess.run(["bash", "-c", f"source '{env_sh}'"],
                              env={**os.environ, "STAGE": "multi-org"},
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)


class TestCaptureEnvMultiOrgProfile(unittest.TestCase):
    def capture(self, **env):
        with tempfile.TemporaryDirectory() as d:
            full = {**os.environ, "RESULTS_DIR": d, "STAGE": "t", "INSIGHTS_RBAC_DIR": REPO, **env}
            subprocess.run(["bash", os.path.join(HERE, "capture-env.sh")], env=full, check=True,
                           capture_output=True, text=True, timeout=120)
            with open(os.path.join(d, "ENV.txt")) as f:
                return f.read()

    def profile(self, text):
        return next(line for line in text.splitlines() if line.startswith("load profile:"))

    def test_multi_org_profile_line(self):
        line = self.profile(self.capture(ORG_COUNT="1000", GROUPS_PER_ORG="10", PRINCIPALS_PER_ORG="10",
                                         ADMIN_FRACTION="0.5"))
        for needle in ("orgs=1000", "groups/org=10", "principals/org=10", "admin=50%", "concurrency=20"):
            self.assertIn(needle, line)

    def test_default_profile_line_is_unchanged(self):
        line = self.profile(self.capture())
        self.assertIn("users=100 (org 100001)", line)
        self.assertNotIn("orgs=", line)


if __name__ == "__main__":
    unittest.main()
