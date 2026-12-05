"""Targeted safe-probe checks (single GET per path, content signature required) against local test servers."""
import http.server
import threading

import pytest

from guardian.core.dispatcher import run_mode

NEW_IDS = {"WEB-BACKUP-001", "WEB-DBADMIN-001", "WEB-APIDOCS-001", "WEB-DEBUG-003", "WEB-GQL-001"}

EXPOSED = {
    "/backup.sql": b"-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
    "/adminer.php": b"<html><title>Login - Adminer</title></html>",
    "/docs": b"<html><div id='swagger-ui'></div><script src='swagger-ui-bundle.js'></script></html>",
    "/metrics": b"# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 3\n",
    "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D": b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}',
}


def _handler(routes, default_status, default_body):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if self.path == "/":
                body, st = b"<html><body>ok</body></html>", 200
            elif self.path in routes:
                body, st = routes[self.path], 200
            elif self.path.startswith("/sg-probe-") and default_status == 404 and routes:
                body, st = b"<h1>Page not found</h1>Using the URLconf defined in mysite.urls, Django tried these URL patterns", 404
            else:
                body, st = default_body, default_status
            self.send_response(st)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
    return H


def _serve(h):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


@pytest.fixture
def fast(policy):
    policy.data["website"]["requests_per_second"] = 10
    return policy


def _run(url, policy):
    return run_mode("scan-website", url, policy=policy, options={"level": "safe-probe", "authorize": []})


def test_probes_report_exposed_paths(fast):
    s = _serve(_handler(EXPOSED, 404, b"not found"))
    try:
        r = _run(f"http://127.0.0.1:{s.server_address[1]}/", fast)
    finally:
        s.shutdown()
    ids = {f.rule_id for f in r.findings}
    assert NEW_IDS <= ids, (NEW_IDS - ids, r.errors)
    assert "WEB-DEBUG-001" in ids  # Django debug 404 page on a random path
    assert all(f.status == "Confirmed" for f in r.findings if f.rule_id in NEW_IDS)
    assert any(c.name == "website-exposure-probe" and c.state == "completed" for c in r.checks)


def test_probes_silent_on_spa_catch_all(fast):
    """An SPA that answers every path with index.html (HTTP 200) must not produce exposure findings."""
    s = _serve(_handler({}, 200, b"<!doctype html><html><div id=root></div><script src=/app.js></script></html>"))
    try:
        r = _run(f"http://127.0.0.1:{s.server_address[1]}/", fast)
    finally:
        s.shutdown()
    ids = {f.rule_id for f in r.findings}
    assert not (NEW_IDS & ids), ids
    assert "WEB-DEBUG-001" not in ids
