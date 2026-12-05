"""Second-order (stored) SSTI: arithmetic oracle with a storage proof first."""

import http.server
import re
import threading
from urllib.parse import parse_qs

import pytest
import requests

from tools.second_order_ssti import ENGINES, MARKER, _operands, check

STORE = {}
CLEAN = {}
_ARITH = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")


class _Store(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        if self.path.startswith("/render"):
            rows = "".join(
                "<div>%s</div>" % _ARITH.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), v)
                for v in STORE.values()
            )
            return self._send(200, "<html><body>%s</body></html>" % rows)
        if self.path.startswith("/raw"):
            rows = "".join("<div>%s</div>" % v for v in CLEAN.values())
            return self._send(200, "<html><body>%s</body></html>" % rows)
        return self._send(200, "<html><body>home</body></html>")

    def do_POST(self):  # noqa: N815
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        value = parse_qs(body).get("name", [""])[0]
        if self.path.startswith("/render"):
            STORE["v"] = value
            return self._send(200, "saved")
        if self.path.startswith("/raw"):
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


def test_detects_stored_ssti(target):
    result = check(
        target + "/render",
        param="name",
        sess=_session(),
        timeout=5,
        store_url=target + "/render",
        fetch_url=target + "/render",
        seed=42,
    )
    assert result["vulnerable"] is True
    assert result["engine"] == "jinja2/twig"
    assert result["storage_confirmed"] is True
    assert result["confidence_score"] >= 0.9


def test_rendered_product_matches_operands(target):
    a, b = _operands(7)
    result = check(
        target + "/render",
        param="name",
        sess=_session(),
        timeout=5,
        store_url=target + "/render",
        fetch_url=target + "/render",
        seed=7,
    )
    assert result["payload"] == "{{%d*%d}}" % (a, b)
    assert str(a * b) in result["evidence"][0]


def test_literal_echo_is_not_a_finding(target):
    result = check(
        target + "/raw",
        param="name",
        sess=_session(),
        timeout=5,
        store_url=target + "/raw",
        fetch_url=target + "/raw",
        seed=3,
    )
    assert result["vulnerable"] is False
    assert result["storage_confirmed"] is True
    assert any("echoed literally" in item for item in result["evidence"])


def test_unconfirmed_storage_reports_nothing(target):
    result = check(
        target + "/render",
        param="name",
        sess=_session(),
        timeout=5,
        store_url=target + "/render",
        fetch_url=target + "/nothing",
        seed=3,
    )
    assert result["vulnerable"] is False
    assert result["storage_confirmed"] is False
    assert "storage_not_confirmed" in result["evidence"]


def test_store_failure_returns_zero_confidence():
    result = check(
        "http://127.0.0.1:9/render",
        param="name",
        sess=_session(),
        timeout=0.5,
        store_url="http://127.0.0.1:9/render",
        fetch_url="http://127.0.0.1:9/render",
    )
    assert result["vulnerable"] is False
    assert result["confidence_score"] == 0.0


def test_every_engine_template_has_two_slots():
    for engine, template in ENGINES:
        assert template.count("%d") == 2, engine
    assert MARKER.startswith("sos")


def test_operands_are_four_digits_and_unpredictable():
    first = _operands(1)
    second = _operands(2)
    assert all(1000 <= value <= 9999 for value in first + second)
    assert first != second
