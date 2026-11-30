#!/usr/bin/env python3
"""Load test for rbac-go GET /api/rbac/v1/access/ (the koku critical path).

Stdlib only. Each worker thread owns one keep-alive HTTPConnection so the
numbers reflect server+DB time, not TCP/TLS handshakes.

Each request picks a user at random (seeded per thread). Threads must not
walk the user list in lockstep: all threads hitting the same user at once
causes a cache stampede that a real caller mix would not produce.

Usage:
  python3 loadtest.py --base-url http://localhost:8080 --org 100001 \\
      --users test-user-0..test-user-99 --concurrency 20 --requests 2000

Users must already exist (seed them first, e.g. with
`rbac-go bootstrap --org 100001 --users $(...))`. All users share one
x-rh-identity shape; only the username varies.

Multi-org mode (COST-8626): --orgs N --users-per-org P [--admin-fraction F]
[--org-base 100001] replaces --org/--users with N*P identities, one per
`loaduser-<org_id>-<i>` in org <org-base>+k, each carrying its own org_id and a
deterministic is_org_admin (the same rules go_fixture.py seeds the database
with). Each request still picks one identity uniformly at random.

The sequential prime pass (one request per identity) is also a correctness
sweep: its failures are not in the measured stats but are saved as
`prime_errors` and warned about on stderr.

Failures are attributed, not just counted: every failed request is recorded by
HTTP status (errors_by_status) and by kind (errors_by_kind: timeout,
connection_error, http_4xx, http_5xx, client_exception). `errors` stays the
grand total. --timeout (seconds, default 30) is the per-socket-operation
timeout: it bounds each blocking connect/read, not the total request duration,
so a server that trickles bytes can still outlive it without being counted as
a timeout.

Compares runs via --save/--compare JSON result files.
"""

import argparse
import base64
import concurrent.futures
import http.client
import json
import random
import socket
import statistics
import sys
import time
import urllib.parse

import go_fixture


def identity_header(org_id, username, is_admin=False):
    payload = {
        "org_id": org_id,
        "identity": {
            "account_number": "1111111",
            "org_id": org_id,
            "type": "User",
            "user": {
                "username": username,
                "email": f"{username}@example.com",
                "is_org_admin": is_admin,
            },
        },
    }
    return base64.b64encode(json.dumps(payload).encode()).decode()


def percentile(data, pct):
    if not data:
        return 0.0
    ordered = sorted(data)
    k = (len(ordered) - 1) * (pct / 100.0)
    lo, hi = int(k), min(int(k) + 1, len(ordered) - 1)
    frac = k - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def expand_users(spec):
    """Accept 'alice' or 'base-0..N' ranges."""
    import re

    m = re.fullmatch(r"(.+)-(\d+)\.\.(\d+)", spec)
    if not m:
        return [spec]
    prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
    return [f"{prefix}-{i}" for i in range(lo, hi + 1)]


def multi_org_headers(orgs, users_per_org, admin_fraction=0.5, org_base=go_fixture.ORG_BASE):
    """One X-Rh-Identity header per user: orgs x users_per_org, in org-major
    order, each with its own org_id and the deterministic admin split."""
    shape = go_fixture.Shape(orgs, 1, users_per_org, admin_fraction, org_base)
    return [identity_header(oid, name, admin) for _, _, oid, name, admin, _ in go_fixture.identities(shape)]


ERROR_KINDS = ("timeout", "connection_error", "http_4xx", "http_5xx", "client_exception")


def new_errors():
    return {"by_status": {}, "by_kind": {k: 0 for k in ERROR_KINDS}}


def classify_exception(exc):
    """Map a client-side exception to an error kind.

    Order matters: timeouts are OSErrors, and http.client.RemoteDisconnected is
    both a ConnectionError and a BadStatusLine, so the specific checks come first.
    """
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, (ConnectionError, socket.gaierror)):
        return "connection_error"
    return "client_exception"


def record_http_status(errors, status):
    errors["by_status"][str(status)] = errors["by_status"].get(str(status), 0) + 1


def record_http_kind(errors, status):
    errors["by_kind"]["http_5xx" if status >= 500 else "http_4xx"] += 1


def merge_errors(into, other):
    for status, n in other["by_status"].items():
        into["by_status"][status] = into["by_status"].get(status, 0) + n
    for kind, n in other["by_kind"].items():
        into["by_kind"][kind] += n


def error_total(errors):
    return sum(errors["by_kind"].values())


def worker(base, path, headers_list, picks, timeout=30.0):
    """One thread: reuse a single connection, record latencies in ms and
    failures by status and kind."""
    url = urllib.parse.urlparse(base)
    conn_cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    port = url.port or (443 if url.scheme == "https" else 80)
    conn = conn_cls(url.hostname, port, timeout=timeout)
    lat, errors = [], new_errors()
    try:
        for pick in picks:
            headers = {"X-Rh-Identity": headers_list[pick]}
            start = time.perf_counter()
            try:
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    # Record the status as soon as the headers arrive: a body
                    # read that times out must not lose it.
                    record_http_status(errors, resp.status)
                resp.read()
                if resp.status != 200:
                    record_http_kind(errors, resp.status)
                else:
                    lat.append((time.perf_counter() - start) * 1000.0)
            except Exception as exc:
                errors["by_kind"][classify_exception(exc)] += 1
                try:
                    conn.close()
                except Exception:
                    pass
                conn = conn_cls(url.hostname, port, timeout=timeout)
    finally:
        conn.close()
    return lat, errors


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--api-prefix", default="/api/rbac/v1",
                    help="API path prefix (Django default is /api/v1; operator sets /api/rbac)")
    ap.add_argument("--org", help="single-org mode: the org_id for every user")
    ap.add_argument("--users", help="single-org mode: 'alice' or 'user-0..99'")
    ap.add_argument("--orgs", type=int, help="multi-org mode: number of orgs (replaces --org/--users)")
    ap.add_argument("--users-per-org", type=int, default=10, help="multi-org mode: users in each org")
    ap.add_argument("--admin-fraction", type=float, default=0.5,
                    help="multi-org mode: fraction of each org's users sent as is_org_admin")
    ap.add_argument("--org-base", type=int, default=go_fixture.ORG_BASE,
                    help="multi-org mode: org_id of the first org; org k is org-base + k")
    ap.add_argument("--application", default="cost-management")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--requests", type=int, default=2000, help="total requests")
    ap.add_argument("--warmup", type=int, default=200, help="warmup requests (excluded)")
    ap.add_argument("--timeout", type=float, default=30.0,
                    help="per-socket-operation timeout in seconds (default 30); a blocking connect/read past it is counted as 'timeout'")
    ap.add_argument("--save", default=None, help="write JSON result to file")
    ap.add_argument("--compare", default=None, help="compare against saved JSON result")
    args = ap.parse_args()

    if args.orgs is not None:
        if args.orgs < 1 or args.users_per_org < 1:
            ap.error("--orgs and --users-per-org must be at least 1")
        headers = multi_org_headers(args.orgs, args.users_per_org, args.admin_fraction, args.org_base)
    elif args.org and args.users:
        headers = [identity_header(args.org, u) for u in expand_users(args.users)]
    else:
        ap.error("give --org and --users, or --orgs")
    path = f"{args.api_prefix}/access/?application={args.application}&limit={args.limit}"

    def run(total):
        per_thread = total // args.concurrency
        lat, errors = [], new_errors()
        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            futs = []
            for t in range(args.concurrency):
                rng = random.Random(t)
                picks = [rng.randrange(len(headers)) for _ in range(per_thread)]
                futs.append(ex.submit(worker, args.base_url, path, headers, picks, args.timeout))
            for f in concurrent.futures.as_completed(futs):
                l, e = f.result()
                lat.extend(l)
                merge_errors(errors, e)
        return lat, errors, time.perf_counter() - t0

    # prime: one request per identity. Excluded from the stats, but its errors are kept.
    _, prime_errors = worker(args.base_url, path, headers, range(len(headers)), args.timeout)
    if error_total(prime_errors):
        print(f"warning: {error_total(prime_errors)} of {len(headers)} prime requests failed: "
              f"{prime_errors['by_status'] or prime_errors['by_kind']}", file=sys.stderr)
    run(args.warmup)  # warmup: connections, caches, query plans
    lat, errors, elapsed = run(args.requests)

    result = {
        "endpoint": path,
        "users": len(headers),
        "concurrency": args.concurrency,
        "requests": len(lat),
        "errors": error_total(errors),
        "prime_errors": error_total(prime_errors),
        "errors_by_status": dict(sorted(errors["by_status"].items())),
        "errors_by_kind": errors["by_kind"],
        "elapsed_s": round(elapsed, 3),
        "rps": round(len(lat) / elapsed, 1) if elapsed else 0,
        "mean_ms": round(statistics.mean(lat), 3) if lat else 0,
        "p50_ms": round(percentile(lat, 50), 3),
        "p95_ms": round(percentile(lat, 95), 3),
        "p99_ms": round(percentile(lat, 99), 3),
        "max_ms": round(max(lat), 3) if lat else 0,
    }
    print(json.dumps(result, indent=2))
    if args.save:
        with open(args.save, "w") as f:
            json.dump(result, f, indent=2)
        print(f"saved to {args.save}", file=sys.stderr)
    if args.compare:
        with open(args.compare) as f:
            base = json.load(f)
        print("\nvs baseline %s:" % args.compare, file=sys.stderr)
        for k in ("mean_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms", "rps"):
            b, c = base.get(k, 0), result.get(k, 0)
            delta = ((c - b) / b * 100) if b else 0
            print(f"  {k}: baseline={b} current={c} ({delta:+.1f}%)", file=sys.stderr)


if __name__ == "__main__":
    main()
