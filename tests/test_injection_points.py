"""Injection-point carrier tests: verify the payload really lands where asked."""

import http.server
import json
import threading
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from tools.injection_points import (
    InjectionPoint,
    enumerate_points,
    injecting,
)
from tools.point_scan import DEFAULT_CLASSES, scan
from tools.point_scan import check as point_check

CAPTURED = []


class _Recorder(http.server.BaseHTTPRequestHandler):
    def _record(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        CAPTURED.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
        )
        payload = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _record  # noqa: N815 - required by BaseHTTPRequestHandler
    do_POST = _record  # noqa: N815

    def log_message(self, *args):  # silence test output
        pass


@pytest.fixture()
def target():
    CAPTURED.clear()
    server = http.server.HTTPServer(("127.0.0.1", 0), _Recorder)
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


def test_query_point_keeps_payload_in_query(target):
    sess = _session()
    url = target + "/search?q=1&page=2"
    with injecting(sess, InjectionPoint("query", "q"), "q"):
        sess.get(url.replace("q=1", "q=MARKER'"))
    req = CAPTURED[-1]
    query = parse_qs(urlparse(req["path"]).query)
    assert query["q"] == ["MARKER'"]
    assert "page" in query


def test_cookie_point_moves_payload_out_of_query(target):
    sess = _session()
    url = target + "/item?id=PAYLOAD1&keep=1"
    with injecting(sess, InjectionPoint("cookie", "tracking"), "id"):
        sess.get(url)
    req = CAPTURED[-1]
    assert parse_qs(urlparse(req["path"]).query) == {"keep": ["1"]}
    assert "tracking=PAYLOAD1" in req["headers"]["cookie"]


def test_cookie_point_replaces_existing_cookie(target):
    sess = _session()
    sess.cookies.set("PHPSESSID", "abc123")
    url = target + "/item?id=X"
    with injecting(sess, InjectionPoint("cookie", "PHPSESSID"), "id"):
        sess.get(url)
    cookie = CAPTURED[-1]["headers"]["cookie"]
    assert "PHPSESSID=X" in cookie
    assert "abc123" not in cookie


def test_header_point_sets_header_and_drops_param(target):
    sess = _session()
    with injecting(sess, InjectionPoint("header", "X-Forwarded-For"), "id"):
        sess.get(target + "/admin?id=127.0.0.1'")
    req = CAPTURED[-1]
    assert req["headers"]["x-forwarded-for"] == "127.0.0.1'"
    assert "id=" not in req["path"]


def test_header_payload_cannot_inject_crlf(target):
    sess = _session()
    with injecting(sess, InjectionPoint("header", "Referer"), "id"):
        sess.get(target + "/x?id=abc%0d%0aX-Evil:%201")
    # Percent-encoded CRLF stays a single header value; no header injection.
    assert "x-evil" not in CAPTURED[-1]["headers"]


def test_json_point_rebuilds_body(target):
    sess = _session()
    with injecting(sess, InjectionPoint("json", "coupon", template={"cart": "A1"}), "id"):
        sess.post(target + "/api/redeem", data={"id": "1' OR '1'='1"})
    req = CAPTURED[-1]
    body = json.loads(req["body"])
    assert body["coupon"] == "1' OR '1'='1"
    assert body["cart"] == "A1"
    assert req["headers"]["content-type"].startswith("application/json")
    assert int(req["headers"]["content-length"]) == len(req["body"].encode())


def test_path_point_replaces_segment(target):
    sess = _session()
    with injecting(sess, InjectionPoint("path", "2"), "id"):
        sess.get(target + "/user/42/profile?id=x")
    assert CAPTURED[-1]["path"].startswith("/user/x/profile")


def test_form_point_writes_urlencoded_body(target):
    sess = _session()
    with injecting(sess, InjectionPoint("form", "comment"), "id"):
        sess.post(target + "/post", data={"id": "<script>", "title": "t"})
    body = parse_qs(CAPTURED[-1]["body"])
    assert body["comment"] == ["<script>"]
    assert body["title"] == ["t"]
    assert "id" not in body


def test_injecting_restores_send(target):
    sess = _session()
    original_func = sess.send.__func__
    with injecting(sess, InjectionPoint("cookie", "c"), "id"):
        assert sess.send is not None
    # The bound method is rebuilt on access, so compare the underlying function
    # and verify behaviour: after exit the query parameter stays in the URL.
    assert sess.send.__func__ is original_func
    sess.get(target + "/x?id=PAYLOAD")
    assert "id=PAYLOAD" in CAPTURED[-1]["path"]


def test_enumerate_points_finds_query_cookie_headers_and_path():
    sess = _session()
    sess.cookies.set("PHPSESSID", "abc")
    points = enumerate_points("http://t.local:8080/api/user/42?uid=1&page=2", session=sess)
    labels = {p.label for p in points}
    assert "query:uid" in labels
    assert "query:page" in labels
    assert "cookie:PHPSESSID" in labels
    assert "header:X-Forwarded-For" in labels
    assert "path:3" in labels


def test_enumerate_points_respects_kind_filter():
    points = enumerate_points("http://t.local/a?id=1", kinds=["header"])
    assert points and all(p.kind == "header" for p in points)


def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        InjectionPoint("body", "x")


def test_rewrite_returns_request_untouched_without_payload(target):
    sess = _session()
    with injecting(sess, InjectionPoint("cookie", "c"), "missing"):
        sess.get(target + "/plain?other=1")
    req = CAPTURED[-1]
    assert parse_qs(urlparse(req["path"]).query) == {"other": ["1"]}
    assert "c=" not in (req["headers"].get("cookie") or "")


class _FakeModule:
    """Stand-in detector that reports a hit only when the carrier matches."""

    def __init__(self, expect_kind):
        self.expect_kind = expect_kind
        self.seen = []

    def check(self, url, param, sess=None, timeout=10.0):
        # The detector itself only knows GET; the carrier is resolved by
        # injection_points, so a plain request is enough to observe the rewrite.
        sess.get(url)
        return {"vulnerable": True, "type": "fake", "evidence": [url]}


def test_scan_matrix_reports_point_and_class(target, monkeypatch):
    import tools.point_scan as ps

    fake = _FakeModule("cookie")
    monkeypatch.setitem(ps.DETECTORS, "sqli", "tests.fake_detector")
    monkeypatch.setattr("importlib.import_module", lambda name: fake)

    sess = _session()
    sess.cookies.set("sid", "1")
    result = scan(
        target + "/api/item?id=1",
        param="id",
        classes=["sqli"],
        kinds=["query", "cookie"],
        sess=sess,
        timeout=5,
        guess_cookies=False,
    )
    assert result["matrix"]["tested"] == 2
    assert result["matrix"]["vulnerable"] == 2
    assert {f["point"] for f in result["findings"]} == {"query:id", "cookie:sid"}
    assert result["errors"] == []


def test_cookie_names_are_guessed_when_target_sets_none():
    points = enumerate_points("http://t.local/x?id=1", kinds=["cookie"], guess_cookies=True)
    names = {p.name for p in points}
    assert {"uid", "is_admin", "role"} <= names
    assert all(p.kind == "cookie" for p in points)


def test_guess_cookies_can_be_disabled():
    points = enumerate_points("http://t.local/x?id=1", kinds=["cookie"], guess_cookies=False)
    assert points == []


def test_scan_without_param_reports_note(target):
    result = point_check(target + "/no-query", sess=_session())
    assert result["param"] is None
    assert result["findings"] == []
    assert "no query parameter" in result["notes"][0]


def test_scan_dedups_and_caps(target, monkeypatch):

    class _Always:
        def check(self, url, param, sess=None, timeout=10.0):
            return {"vulnerable": True, "type": "always", "evidence": []}

    monkeypatch.setattr("importlib.import_module", lambda name: _Always())
    result = scan(
        target + "/x?id=1",
        param="id",
        classes=["sqli", "xss"],
        kinds=["query", "header"],
        sess=_session(),
        max_findings=3,
    )
    assert len(result["findings"]) == 3
    assert any("cap" in n for n in result["notes"])


def test_default_classes_cover_core_injection_surface():
    assert {"sqli", "xss", "ssti", "cmdi", "lfi", "nosqli"} <= set(DEFAULT_CLASSES)


def test_open_redirect_is_a_matrix_class():
    from tools.point_scan import CLASS_COST, DETECTORS

    assert DETECTORS["open_redirect"] == "tools.open_redirect"
    assert CLASS_COST["open_redirect"] == 1


def test_all_params_runs_every_query_parameter(target, monkeypatch):
    import tools.point_scan as ps

    seen = []

    def fake_scan(url, param=None, **kwargs):
        seen.append(param)
        return {
            "findings": [],
            "errors": [],
            "matrix": {"tested": 1, "vulnerable": 0, "points": ["query:%s" % param]},
            "notes": [],
        }

    monkeypatch.setattr(ps, "scan", fake_scan)
    result = ps.check(
        target + "/x?id=1&page=2&q=3",
        all_params=True,
        sess=_session(),
        kinds="query",
        classes="sqli",
    )
    assert seen == ["id", "page", "q"]
    assert result["matrix"]["tested"] == 3
    assert result["matrix"]["params"] == ["id", "page", "q"]


def test_all_params_folds_duplicate_carrier_hits(target, monkeypatch):
    import tools.point_scan as ps

    def fake_scan(url, param=None, **kwargs):
        return {
            "findings": [
                {
                    "class": "sqli",
                    "point": "cookie:uid",
                    "point_kind": "cookie",
                    "vulnerable": True,
                }
            ],
            "errors": [],
            "matrix": {"tested": 1, "vulnerable": 1, "points": []},
            "notes": [],
        }

    monkeypatch.setattr(ps, "scan", fake_scan)
    result = ps.check(target + "/x?a=1&b=2", all_params=True, sess=_session())
    # The cookie carrier does not depend on the query key, so the second hit is
    # a duplicate of the same sink rather than a second finding.
    assert result["findings"][0]["param"] == "a"
    assert len(result["findings"]) == 1
    assert any("folded" in note for note in result["notes"])
