#!/usr/bin/env python3
"""Deterministic tests for the load harness error taxonomy (COST-8624).

Stdlib only: a stub http.server plays the service and misbehaves on demand, and
loadtest.py / report.py are exercised exactly as the stage scripts use them.

  python3 scripts/loadtest/test_loadtest.py
"""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LOADTEST = os.path.join(HERE, "loadtest.py")
sys.path.insert(0, HERE)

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


class LoadtestHarness(unittest.TestCase):
    def run_loadtest(self, modes, requests=10):
        """Run loadtest.py against a stub with the given mode cycle; return the saved JSON."""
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
                "--org", "100001", "--users", "u",
                "--timeout", str(TIMEOUT_S), "--warmup", "0",
                "--requests", str(requests), "--concurrency", "2",
                "--save", out.name,
            ],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out.name) as f:
            return json.load(f)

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


if __name__ == "__main__":
    unittest.main()
