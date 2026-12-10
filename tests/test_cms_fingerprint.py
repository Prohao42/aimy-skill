import re

import requests
import responses

from tools.cms_fingerprint import fingerprint
from tools.payload_engine import WAF_STRATEGIES
from tools.waf_bypass import WAF_BLOCK_SIGNATURES, classify_block


class _Resp:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.text = text


class TestCmsFingerprint:
    @responses.activate
    def test_v5_74cms_detected(self):
        responses.add(
            responses.GET,
            re.compile(r"http://t\.com/index/safe/index\.html"),
            body="<html>safe</html>",
            status=200,
        )
        responses.add(
            responses.GET, re.compile(r"http://t\.com/plus/ajax_user\.php"), body="x", status=404
        )
        responses.add(responses.GET, re.compile(r"http://t\.com/.*"), body="", status=404)
        sess = requests.Session()
        r = fingerprint("http://t.com", sess=sess, timeout=5)
        assert r["cms"] == "74cms"
        assert r["version"] == "v5.x"
        assert r["matched_vulns"]
        assert r["catchall"] is False

    @responses.activate
    def test_v3_74cms_detected(self):
        responses.add(
            responses.GET, re.compile(r"http://t\.com/plus/ajax_user\.php"), body="ajax", status=200
        )
        responses.add(
            responses.GET, re.compile(r"http://t\.com/index/safe/index\.html"), body="x", status=404
        )
        responses.add(responses.GET, re.compile(r"http://t\.com/.*"), body="", status=404)
        sess = requests.Session()
        r = fingerprint("http://t.com", sess=sess, timeout=5)
        assert r["cms"] == "74cms"
        assert r["version"] == "v3.x"
        assert any("SQL" in v["name"] for v in r["matched_vulns"])
        assert r["catchall"] is False


class TestCatchAll:
    """Issue #12: SPA catch-all sites (every path returns 200 with the same
    shell page) must not be fingerprinted as a CMS from status codes."""

    SPA_SHELL = "<html><body><div id=app>SPA shell</div></body></html>"

    @responses.activate
    def test_spa_catchall_is_not_74cms(self):
        responses.add(
            responses.GET, re.compile(r"http://spa\.com/.*"), body=self.SPA_SHELL, status=200
        )
        r = fingerprint("http://spa.com", timeout=5)
        assert r["catchall"] is True
        assert r["cms"] == ""
        assert r["confidence"] == 0.0
        assert r["matched_vulns"] == []

    @responses.activate
    def test_spa_catchall_does_not_block_body_signature(self):
        # A catch-all shell that genuinely contains a product signature
        # (e.g. the app loads Matomo) is still a real body-signal hit.
        responses.add_callback(
            responses.GET,
            re.compile(r"http://m\.com/.*"),
            callback=lambda req: (200, {}, "<title>Sign in - Matomo</title>"),
        )
        r = fingerprint("http://m.com", timeout=5)
        assert r["catchall"] is True
        assert r["cms"] == "Matomo"


class TestProductFingerprints:
    @responses.activate
    def test_spip_detected(self):
        responses.add(
            responses.GET,
            re.compile(r"http://s\.com/spip\.php.*"),
            body="<html>SPIP 4.1.11</html>",
            status=200,
        )
        responses.add(responses.GET, re.compile(r"http://s\.com/.*"), body="", status=404)
        r = fingerprint("http://s.com", timeout=5)
        assert r["cms"] == "SPIP"
        assert r["version"] == "4.1.11"
        assert any(v["cve"] == "CVE-2023-27372" for v in r["matched_vulns"])

    @staticmethod
    def _callback(base, title):
        def _cb(request):
            if request.url.split("?", 1)[0].rstrip("/") == base:
                return (200, {}, title)
            return (404, {}, "")

        return _cb

    @responses.activate
    def test_matomo_body_only(self):
        responses.add_callback(
            responses.GET,
            re.compile(r"http://m\.com/.*"),
            callback=self._callback("http://m.com", "<title>Sign in - Matomo</title>"),
        )
        r = fingerprint("http://m.com", timeout=5)
        assert r["cms"] == "Matomo"

    @responses.activate
    def test_plesk_body_only(self):
        responses.add_callback(
            responses.GET,
            re.compile(r"http://p\.com/.*"),
            callback=self._callback("http://p.com", "Plesk Obsidian 18.0.79"),
        )
        r = fingerprint("http://p.com", timeout=5)
        assert r["cms"] == "Plesk"
        assert r["version"] == "18.0.79"

    @responses.activate
    def test_phpmyadmin_body_only(self):
        responses.add_callback(
            responses.GET,
            re.compile(r"http://pma\.com/.*"),
            callback=self._callback("http://pma.com", "Welcome to phpMyAdmin"),
        )
        r = fingerprint("http://pma.com", timeout=5)
        assert r["cms"] == "phpMyAdmin"


class TestBaotaSupport:
    def test_baota_strategy_in_payload_engine(self):
        assert "baota" in WAF_STRATEGIES
        assert "btwaf" in WAF_STRATEGIES
        assert "double_url" in WAF_STRATEGIES["baota"]["priority"]

    def test_baota_block_signature(self):
        assert "baota" in WAF_BLOCK_SIGNATURES

        class R:
            status_code = 403
            headers = {}
            text = "您的请求已被拦截 - btwaf"

        assert classify_block(R()) == "baota"

    def test_baota_generation(self):
        from tools.payload_engine import generate_sqli_error

        payloads = generate_sqli_error("string", waf_name="baota")
        assert len(payloads) > 0
