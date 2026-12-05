"""Second-order (stored) XSS: store/fetch proof plus escape-aware rendering."""

import http.server
import threading
from html import escape
from urllib.parse import parse_qs

import pytest
import requests

from tools.second_order_xss import MARKER, _is_unescaped, check

STORE = {}
CLEAN = {}


class _Store(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        if self.path.startswith("/raw"):
            rows = "".join("<div>%s</div>" % item for item in STORE.values())
            return self._send(200, "<html><body>%s</body></html>" % rows)
        if self.path.startswith("/escaped"):
            rows = "".join("<div>%s</div>" % escape(item, quote=True) for item in CLEAN.values())
            return self._send(200, "<html><body>%s</body></html>" % rows)
        return self._send(200, "<html><body>home</body></html>")

    def do_POST(self):  # noqa: N815
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        value = parse_qs(body).get("comment", [""])[0]
        if self.path.startswith("/raw"):
            STORE["v"] = value
            return self._send(200, "saved")
        if self.path.startswith("/escaped"):
            CLEAN["v"] = value
            return self._send(200, "saved")
        return self._send(200, "ignored")

    def log_message(self, *args):
        pass


@pytest.fixture()
def target():
    STORE.clear()
    CLEAN.clear()
    server = http.server.HTTPServer(("127.0.0.1", 0), _Store)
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


def test_detects_stored_xss(target):
    result = check(
        target + "/raw",
        param="comment",
        sess=_session(),
        timeout=5,
        store_url=target + "/raw",
        fetch_url=target + "/raw",
    )
    assert result["vulnerable"] is True
    assert result["type"] == "stored_xss"
    assert result["storage_confirmed"] is True
    assert result["confidence_score"] >= 0.9
    assert "<script>" in (result["payload"] or "")


def test_escaped_render_is_not_a_finding(target):
    result = check(
        target + "/escaped",
        param="comment",
        sess=_session(),
        timeout=5,
        store_url=target + "/escaped",
        fetch_url=target + "/escaped",
    )
    assert result["vulnerable"] is False
    assert result["storage_confirmed"] is True
    assert result["escaped"] is True
    assert any("escaped" in item for item in result["evidence"])


def test_unconfirmed_storage_reports_nothing(target):
    # Store to a path that keeps the value, fetch from one that never renders it.
    result = check(
        target + "/raw",
        param="comment",
        sess=_session(),
        timeout=5,
        store_url=target + "/raw",
        fetch_url=target + "/nothing-here",
    )
    assert result["vulnerable"] is False
    assert result["storage_confirmed"] is False
    assert "storage_not_confirmed" in result["evidence"]


def test_store_failure_returns_cleanly():
    sess = _session()
    result = check(
        "http://127.0.0.1:9/raw",
        param="comment",
        sess=sess,
        timeout=0.5,
        store_url="http://127.0.0.1:9/raw",
        fetch_url="http://127.0.0.1:9/raw",
    )
    assert result["vulnerable"] is False
    assert result["confidence_score"] == 0.0


def test_unescaped_helper_rejects_escaped_only():
    payload = "<script>alert(1)</script>"
    assert _is_unescaped("<div><script>alert(1)</script></div>", payload) is True
    assert _is_unescaped("<div>&lt;script&gt;alert(1)&lt;/script&gt;</div>", payload) is False
    assert _is_unescaped("<div>nothing</div>", payload) is False


def test_payloads_carry_marker_for_location():
    from tools.second_order_xss import PAYLOADS

    assert len(PAYLOADS) >= 3
    assert all("<" in p for p in PAYLOADS)
    assert MARKER.startswith("sox")
