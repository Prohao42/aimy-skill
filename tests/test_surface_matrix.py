"""Surface matrix: crawl-derived parameter points and matrix orchestration."""

import http.server
import threading

import pytest
import requests

from tools.surface_matrix import (
    DEFAULT_CLASSES,
    SurfacePoint,
    _dedupe,
    _priority,
    discover,
    run,
)

INDEX = """<html><body>
<a href="/item?id=7">item</a>
<a href="/geo?ip=1.2.3.4">geo</a>
<form action="/search" method="GET"><input name="q"></form>
<form action="/comment" method="POST"><input name="comment"><input name="title"></form>
</body></html>"""


class _Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        if self.path == "/":
            body = INDEX
        else:
            body = "<html><body>ok</body></html>"
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET  # noqa: N815

    def log_message(self, *args):
        pass


@pytest.fixture()
def site():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Site)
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


def test_priority_prefers_identifier_parameters():
    assert _priority(SurfacePoint("http://t/a", "id")) == 0
    assert _priority(SurfacePoint("http://t/a", "order_id")) == 0
    assert _priority(SurfacePoint("http://t/a", "q")) == 1
    assert _priority(SurfacePoint("http://t/a", "x", method="POST")) == 2
    assert _priority(SurfacePoint("http://t/a", "anything")) == 3


def test_dedupe_removes_repeats_and_empty_params():
    points = [
        SurfacePoint("http://t/a", "id"),
        SurfacePoint("http://t/a", "id"),
        SurfacePoint("http://t/a", ""),
        SurfacePoint("http://t/a", "id", method="POST"),
    ]
    out = _dedupe(points)
    assert len(out) == 2
    assert {p.method for p in out} == {"GET", "POST"}


def test_discover_finds_links_and_forms(site):
    result = discover(site + "/", sess=_session(), timeout=5, max_pages=3, max_depth=1)
    points = result["points"]
    labels = {(p.param, p.method) for p in points}
    assert ("id", "GET") in labels
    assert ("ip", "GET") in labels
    assert ("q", "GET") in labels
    assert ("comment", "POST") in labels
    assert result["summary"]["surface_points"] >= 4


def test_discover_orders_identifier_params_first(site):
    result = discover(site + "/", sess=_session(), timeout=5, max_pages=3, max_depth=1)
    first = result["points"][0]
    assert first.param in ("id", "ip")


def test_run_reports_findings_with_surface_context(site, monkeypatch):
    import tools.surface_matrix as sm

    def fake_scan(url, param=None, classes=None, kinds=None, sess=None, timeout=10.0, **kw):
        return {
            "findings": [
                {
                    "class": "sqli",
                    "point": "cookie:uid",
                    "point_kind": "cookie",
                    "vulnerable": True,
                    "type": "error",
                    "confidence_score": 0.85,
                }
            ],
            "errors": [],
            "matrix": {"tested": 1},
        }

    monkeypatch.setattr(sm.point_scan, "scan", fake_scan)
    result = run(
        site + "/",
        sess=_session(),
        classes=["sqli"],
        max_endpoints=2,
        max_points=3,
        max_pages=2,
    )
    assert result["surface"]["points_tested"] == 2
    assert result["summary"]["vulnerable"] == 2
    assert result["summary"]["by_carrier"] == {"cookie": 2}
    assert len(result["summary"]["hit_points"]) == 2
    assert all(hit.endswith(":cookie:uid") for hit in result["summary"]["hit_points"])
    assert all(f["url"].startswith(site) for f in result["findings"])


def test_run_caps_endpoints_and_reports_note(site, monkeypatch):
    import tools.surface_matrix as sm

    monkeypatch.setattr(
        sm.point_scan,
        "scan",
        lambda *a, **k: {"findings": [], "errors": [], "matrix": {"tested": 1}},
    )
    result = run(site + "/", sess=_session(), max_endpoints=1, max_pages=2)
    assert result["surface"]["points_tested"] == 1
    assert any("not tested" in note for note in result["notes"])


def test_run_records_scan_errors(site, monkeypatch):
    import tools.surface_matrix as sm

    def boom(*args, **kwargs):
        raise RuntimeError("scan blew up")

    monkeypatch.setattr(sm.point_scan, "scan", boom)
    result = run(site + "/", sess=_session(), max_endpoints=2, max_pages=2)
    assert result["errors"]
    assert result["summary"]["vulnerable"] == 0


def test_default_classes_stay_cheap():
    assert DEFAULT_CLASSES == ("sqli", "xss")
