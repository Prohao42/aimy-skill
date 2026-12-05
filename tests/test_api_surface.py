"""OpenAPI surface: spec discovery, operation parsing, anonymous-access verdicts."""

import http.server
import json
import threading

import pytest
import requests

from tools.api_surface import (
    SPEC_PATHS,
    _is_exposure,
    check,
    find_spec,
    parse_operations,
)

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "lab", "version": "1"},
    "paths": {
        "/api/users/{id}": {
            "get": {
                "summary": "read user",
                "security": [{"bearer": []}],
                "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
            }
        },
        "/api/public/status": {"get": {"summary": "health"}},
        "/api/admin": {"get": {"security": [{"bearer": []}]}},
        "/api/loginpage": {"get": {"security": [{"cookie": []}]}},
    },
}


SPEC_SECURE = {
    "openapi": "3.0.0",
    "info": {"title": "lab-secure", "version": "1"},
    "paths": {
        "/api/users/{id}": {
            "get": {
                "security": [{"bearer": []}],
                "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
            }
        }
    },
}


class _Api(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, content_type="application/json"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        path = self.path.split("?")[0]
        if path == "/v3/api-docs":
            return self._send(200, json.dumps(SPEC))
        if path == "/secure/v3/api-docs":
            return self._send(200, json.dumps(SPEC_SECURE))
        if path == "/secure/api/users/1":
            return self._send(401, json.dumps({"error": "unauthorized"}))
        if path.startswith("/api/users/"):
            return self._send(200, json.dumps({"id": 1, "email": "a@b.c", "role": "admin"}))
        if path == "/api/public/status":
            return self._send(200, json.dumps({"status": "ok", "version": "1.2.3"}))
        if path == "/api/admin":
            return self._send(401, json.dumps({"error": "unauthorized"}))
        if path == "/api/loginpage":
            return self._send(200, "<html><body>Please login</body></html>", "text/html")
        return self._send(404, "{}")

    def log_message(self, *args):
        pass


@pytest.fixture()
def api():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Api)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _session():
    sess = requests.Session()
    sess.trust_env = False
    sess.verify = False
    return sess


def test_find_spec_from_common_path(api):
    url, spec = find_spec(api, sess=_session(), timeout=5)
    assert url and url.endswith("/v3/api-docs")
    assert "paths" in spec


def test_find_spec_returns_none_without_document():
    assert find_spec("http://127.0.0.1:9", sess=_session(), timeout=0.4) == (None, None)


def test_parse_operations_marks_security_and_fills_path_params(api):
    _, spec = find_spec(api, sess=_session(), timeout=5)
    ops = parse_operations(spec, api)
    by_path = {op["path"]: op for op in ops}
    assert by_path["/api/users/{id}"]["secured"] is True
    assert by_path["/api/public/status"]["secured"] is False
    assert by_path["/api/users/{id}"]["url"].endswith("/api/users/1")


def test_check_finds_anonymous_access_on_secured_operation(api):
    result = check(api, sess=_session(), timeout=5)
    assert result["vulnerable"] is True
    assert result["spec_url"].endswith("/v3/api-docs")
    paths = {item["path"] for item in result["findings"]}
    assert paths == {"/api/users/{id}"}
    assert result["confidence_score"] >= 0.9


def test_check_separates_public_from_protected(api):
    result = check(api, sess=_session(), timeout=5)
    assert {item["path"] for item in result["public"]} == {"/api/public/status"}
    protected = {item["path"] for item in result["protected"]}
    assert {"/api/admin", "/api/loginpage"} <= protected


def test_html_login_page_is_not_exposure():
    class Resp:
        status_code = 200
        headers = {"Content-Type": "text/html"}
        text = "<html><body>Please login</body></html>"

    assert _is_exposure(Resp()) is False


def test_empty_json_is_not_exposure():
    class Resp:
        status_code = 200
        headers = {"Content-Type": "application/json"}
        text = "{}"

    assert _is_exposure(Resp()) is False


def test_redirect_is_not_exposure():
    class Resp:
        status_code = 302
        headers = {"Content-Type": "application/json"}
        text = '{"redirect": true}'

    assert _is_exposure(Resp()) is False


def test_no_spec_reports_note():
    result = check("http://127.0.0.1:9", sess=_session(), timeout=0.4)
    assert result["vulnerable"] is False
    assert "no OpenAPI" in result["notes"][0]


def test_spec_paths_cover_major_frameworks():
    joined = " ".join(SPEC_PATHS)
    assert "/v3/api-docs" in joined and "/v2/api-docs" in joined
    assert "/swagger.json" in joined


def test_deployment_prefix_survives_a_query_string(api):
    # Regression: urljoin treats "http://h/secure?x=1" as a file and would climb
    # to the host root, probing the *other* spec and reporting a false positive.
    result = check(api + "/secure?x=1", sess=_session(), timeout=5)
    assert result["spec_url"].endswith("/secure/v3/api-docs")
    assert result["vulnerable"] is False
    assert [item["path"] for item in result["protected"]] == ["/api/users/{id}"]
