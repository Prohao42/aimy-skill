import re
from urllib.parse import parse_qs, urlparse

import requests
import responses

from tools.lfi_scanner import LFIScanner, _normalize_for_payload, check


def _query_file(request):
    return parse_qs(urlparse(request.url).query).get("file", [""])[0]


def _scanner():
    sess = requests.Session()
    sess.trust_env = False
    return LFIScanner(sess, timeout=1.0)


class TestLFIScanner:
    @responses.activate
    def test_traversal_detection(self):
        body = "root:x:0:0:root:/root:/bin/bash"
        responses.add(
            responses.GET,
            re.compile(r"http://test\.com/file\?.*"),
            body=body,
            status=200,
        )

        result = check("http://test.com/file", "file")
        assert result["vulnerable"] is True
        assert len(result["findings"]) > 0
        # evidence 必须非空: FPF 要求 >= min_evidence 条, 否则真 LFI 会被
        # 以 "insufficient_evidence" 丢弃 (曾导致 orchestrator 漏报 LFI).
        assert len(result.get("evidence") or []) > 0
        assert any("lfi:" in e for e in result["evidence"])

    @responses.activate
    def test_no_lfi(self):
        responses.add(
            responses.GET,
            re.compile(r"http://test\.com/file\?.*"),
            body="x",
            status=404,
        )

        result = check("http://test.com/file", "file")
        assert result["vulnerable"] is False

    def test_normalize_strips_payload_variants(self):
        payload = "/proc/self/fd/3"
        escaped = payload.replace("/", r"\/")
        text = "you asked %s / %s / %s" % (
            payload,
            payload.replace("/", "%2F"),
            escaped,
        )
        normalized = _normalize_for_payload(text, payload)
        assert "proc" not in normalized
        assert "self" not in normalized
        assert normalized == "you asked / /"

    @responses.activate
    def test_proc_fd_positive_has_evidence(self):
        def callback(request):
            value = _query_file(request)
            if value.endswith("/proc/self/fd/3"):
                return 200, {}, "PATH=/usr/local/sbin:/usr/bin\x00DOCUMENT_ROOT=/var/www/html"
            return 200, {}, "file not found"

        responses.add_callback(
            responses.GET, re.compile(r"http://test\.com/file\?.*"), callback=callback
        )
        findings = _scanner().check_proc_fd_bruteforce("http://test.com/file", "file")
        assert len(findings) == 1
        assert findings[0]["fd"] == "/proc/self/fd/3"
        assert findings[0]["evidence"].startswith("PATH=")

    @responses.activate
    def test_proc_fd_long_static_page_not_flagged(self):
        responses.add_callback(
            responses.GET,
            re.compile(r"http://test\.com/file\?.*"),
            callback=lambda request: (200, {}, "x" * 80),
        )
        assert _scanner().check_proc_fd_bruteforce("http://test.com/file", "file") == []

    @responses.activate
    def test_proc_fd_reflected_path_not_flagged(self):
        def callback(request):
            return 200, {}, "<html>requested %s</html>" % _query_file(request)

        responses.add_callback(
            responses.GET, re.compile(r"http://test\.com/file\?.*"), callback=callback
        )
        assert _scanner().check_proc_fd_bruteforce("http://test.com/file", "file") == []

    @responses.activate
    def test_session_poison_positive(self):
        def callback(request):
            if _query_file(request) == "/tmp/sess_fixedsid":
                return 200, {}, 'foo|s:5:"hello";'
            return 200, {}, "not found"

        responses.add_callback(
            responses.GET, re.compile(r"http://test\.com/file\?.*"), callback=callback
        )
        findings = _scanner().check_session_poison("http://test.com/file", "file", "fixedsid")
        assert len(findings) == 1
        assert findings[0]["session_path"] == "/tmp/sess_fixedsid"
        assert "|s:5:" in findings[0]["evidence"]

    @responses.activate
    def test_session_poison_static_session_like_page_not_flagged(self):
        responses.add_callback(
            responses.GET,
            re.compile(r"http://test\.com/file\?.*"),
            callback=lambda request: (200, {}, 'static foo|s:5:"hello";'),
        )
        assert _scanner().check_session_poison("http://test.com/file", "file", "fixedsid") == []
