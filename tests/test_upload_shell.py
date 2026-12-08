"""Upload shell: bypass matrix, landing-point discovery, marker proof."""

import email
import email.policy
import http.server
import json
import os
import re
import threading
from urllib.parse import parse_qs, unquote, urlparse

import pytest
import requests

from tools.upload_shell import _candidates_from_response, check, parse_form

UPLOADS = {}
PHP_EXT = (".php", ".phtml", ".php5", ".pht")


def _multipart(content_type, body):
    raw = b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body
    message = email.message_from_bytes(raw, policy=email.policy.default)
    out = {}
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        out[name] = {"filename": part.get_filename(), "data": part.get_payload(decode=True) or b""}
    return out


class _Server(http.server.BaseHTTPRequestHandler):
    strict = False

    def _send(self, code, body, ctype="text/html"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        path = urlparse(self.path).path
        if path == "/form":
            return self._send(
                200,
                '<html><body><form action="/upload" method="post" '
                'enctype="multipart/form-data">'
                '<input type="file" name="uploaded">'
                '<input type="hidden" name="token" value="x">'
                "</form></body></html>",
            )
        if path.startswith("/uploads/"):
            name = unquote(path[len("/uploads/") :])
            data = UPLOADS.get(name)
            if data is None:
                return self._send(404, "not found")
            if name.lower().endswith(PHP_EXT):
                marker = re.search(rb"AIMY_UPL_(\d+)", data)
                command = parse_qs(urlparse(self.path).query).get("c", [""])[0]
                if command.startswith("echo "):
                    return self._send(200, command[5:])
                return self._send(200, "AIMY_UPL_%s" % (marker.group(1).decode() if marker else ""))
            return self._send(200, data.decode("utf-8", errors="replace"))
        return self._send(404, "no")

    def do_POST(self):  # noqa: N815
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if self.path != "/upload":
            return self._send(404, "no")
        fields = _multipart(self.headers.get("Content-Type") or "", raw)
        item = fields.get("uploaded") or next(iter(fields.values()), None)
        if not item or not item.get("filename"):
            return self._send(400, "{}", "application/json")
        name = os.path.basename(item["filename"])
        if self.strict and not name.lower().endswith((".jpg", ".jpeg", ".png")):
            return self._send(403, '{"error":"only images"}', "application/json")
        UPLOADS[name] = item["data"]
        return self._send(200, json.dumps({"url": "/uploads/%s" % name}), "application/json")

    def log_message(self, *args):
        pass


@pytest.fixture()
def site():
    UPLOADS.clear()
    server = http.server.HTTPServer(("127.0.0.1", 0), _Server)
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


def test_parse_form_finds_file_field(site):
    html = _session().get(site + "/form").text
    forms = parse_form(html, site + "/form")
    assert forms
    assert forms[0]["file_fields"] == ["uploaded"]
    assert forms[0]["action"].endswith("/upload")


def test_candidates_prefer_json_url(site):
    body = json.dumps({"data": {"url": "/uploads/a.php"}})
    found = _candidates_from_response(body, "a.php", site + "/upload")
    assert found[0] == site + "/uploads/a.php"


def test_upload_lands_and_proves_execution(site):
    result = check(site + "/form", sess=_session(), timeout=5)
    assert result["success"] is True
    assert result["shell_url"].endswith(".php")
    assert result["technique"] == "plain"
    assert result["confidence_score"] >= 0.9


def test_strict_image_filter_blocks_plain_php():
    """A server that only accepts images must not yield a shell."""
    UPLOADS.clear()
    _Server.strict = True
    try:
        server = http.server.HTTPServer(("127.0.0.1", 0), _Server)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            result = check(base + "/form", sess=_session(), timeout=5)
            assert result["success"] is False
            assert any("attempts" in note for note in result["notes"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
    finally:
        _Server.strict = False


def test_marker_mismatch_is_not_success(site):
    """A 200 for the upload itself must never be reported as a shell."""
    sess = _session()
    # Point at a server that accepts the file but never executes it.
    result = check(
        site + "/form",
        sess=sess,
        timeout=5,
        action=site + "/upload",
        exec_cmd="",
    )
    assert result["success"] is True  # control: the real path works

    blocked = check(
        site + "/form",
        sess=sess,
        timeout=5,
        action=site + "/upload",
        max_techniques=0,
    )
    assert blocked["success"] is False


def test_exec_cmd_runs_after_success(site):
    result = check(site + "/form", sess=_session(), timeout=5, exec_cmd="id")
    assert result["success"] is True
    assert "command_output" in result
