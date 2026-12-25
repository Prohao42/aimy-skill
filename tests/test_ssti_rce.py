import base64
import http.server
import re
import threading
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from tools.ssti_rce import build_payloads, check, detect_template


def _unescape_sq(value):
    return value.replace("\\'", "'").replace("\\\\", "\\")


def _unescape_dq(value):
    return value.replace('\\"', '"').replace("\\\\", "\\")


def _simulate_shell(command):
    wrapper = re.search(r"\{echo,([A-Za-z0-9+/=]+)\}\|\{base64,-d\}\|\{bash\}", command)
    if wrapper:
        command = base64.b64decode(wrapper.group(1)).decode()
    start = re.search(r"printf AIMY_S_%s ([0-9a-f]+)", command)
    if not start:
        return None
    body = "AIMY_S_" + start.group(1)
    outputs = []
    for part in (p.strip() for p in command.split(";")):
        if part.startswith("printf AIMY_"):
            continue
        if part == "id":
            outputs.append("uid=1000(aimy)")
        elif part == "whoami":
            outputs.append("aimy")
        elif part:
            outputs.append("out:" + part)
    body += "".join(outputs)
    end = re.search(r"printf AIMY_E_%s ([0-9a-f]+)", command)
    if end:
        body += "AIMY_E_" + end.group(1)
    return body


def _arith_braces(value):
    m = re.search(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", value)
    return str(int(m.group(1)) * int(m.group(2))) if m else None


def _arith_dollar(value):
    m = re.search(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}", value)
    return str(int(m.group(1)) * int(m.group(2))) if m else None


def _arith_angle(value):
    m = re.search(r"<%=\s*(\d+)\s*\*\s*(\d+)\s*%>", value)
    return str(int(m.group(1)) * int(m.group(2))) if m else None


def _arith_hash(value):
    m = re.search(r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}", value)
    return str(int(m.group(1)) * int(m.group(2))) if m else None


def _arith_thymeleaf(value):
    m = re.search(r"\[\[\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}\]\]", value)
    return str(int(m.group(1)) * int(m.group(2))) if m else None


def _arith_any(value):
    for fn in (_arith_braces, _arith_dollar, _arith_hash, _arith_angle, _arith_thymeleaf):
        product = fn(value)
        if product is not None:
            return product
    return None


class _Server(http.server.BaseHTTPRequestHandler):
    strict = False

    def _send(self, code, body):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        parsed = urlparse(self.path)
        endpoint = parsed.path
        value = parse_qs(parsed.query, keep_blank_values=True).get("name", [""])[0]

        if endpoint == "/ssti_clean":
            return self._send(200, "<html><body>static page with no template</body></html>")
        if endpoint == "/ssti_reflect":
            return self._send(200, "echo:" + value)
        if endpoint == "/ssti_echo_eval":
            product = _arith_any(value)
            return self._send(200, value + (" " + product if product else ""))

        out = None
        if endpoint in ("/ssti_jinja", "/ssti_any") and "{{" in value and "popen(" in value:
            m = re.search(r"popen\('((?:\\.|[^'])*)'\)", value)
            if m:
                out = _simulate_shell(_unescape_sq(m.group(1)))
        if endpoint in ("/ssti_twig", "/ssti_any") and out is None:
            if "|map('system')" in value or "|filter('system')" in value:
                m = re.search(
                    r"\[\s*'((?:\\.|[^'])*)'\s*\]\s*\|\s*(?:map|filter)\('system'\)", value
                )
                if m:
                    out = _simulate_shell(_unescape_sq(m.group(1)))
            elif "registerUndefinedFilterCallback" in value:
                m = re.search(r"getFilter\('((?:\\.|[^'])*)'\)", value)
                if m:
                    out = _simulate_shell(_unescape_sq(m.group(1)))
        if endpoint in ("/ssti_freemarker", "/ssti_any") and out is None:
            if "freemarker.template.utility.Execute" in value:
                m = re.search(r'(?:new\(\)|ex)\("((?:\\.|[^"\\])*)"\)', value)
                if m:
                    out = _simulate_shell(_unescape_dq(m.group(1)))
        if endpoint in ("/ssti_ejs", "/ssti_any") and out is None:
            if "execSync(" in value and "<%=" in value:
                m = re.search(r"execSync\('((?:\\.|[^'])*)'\)", value)
                if m:
                    out = _simulate_shell(_unescape_sq(m.group(1)))
        if out is not None:
            return self._send(200, out)

        product = None
        if endpoint in ("/ssti_jinja", "/ssti_twig"):
            product = _arith_braces(value)
        elif endpoint == "/ssti_freemarker":
            product = _arith_dollar(value)
        elif endpoint == "/ssti_ejs":
            product = _arith_angle(value)
        elif endpoint in ("/ssti_any", "/ssti_arith_only"):
            product = _arith_any(value)
        if product is not None:
            return self._send(200, "result:" + product)
        return self._send(200, "static page")

    def log_message(self, *args):
        pass


@pytest.fixture()
def site():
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


def test_build_payloads_all_engines_marker_split():
    payloads = build_payloads("deadbeef", "id")
    engines = {engine for engine, _ in payloads}
    expected = {
        "jinja2",
        "mako",
        "tornado",
        "twig",
        "smarty",
        "erb",
        "ejs",
        "nunjucks",
        "pug",
        "freemarker",
        "velocity",
        "spel",
        "thymeleaf",
    }
    assert expected <= engines
    assert len(payloads) >= 24
    for engine, payload in payloads:
        assert "AIMY_S_deadbeef" not in payload
        assert "AIMY_E_deadbeef" not in payload
        if engine in ("freemarker", "velocity", "spel", "thymeleaf"):
            assert "{echo," in payload
            assert "|{base64,-d}|{bash}" in payload
            blob = re.search(r"\{echo,([A-Za-z0-9+/=]+)\}", payload).group(1)
            decoded = base64.b64decode(blob).decode()
            assert "printf AIMY_S_%s deadbeef; id; printf AIMY_E_%s deadbeef" in decoded
        else:
            assert "AIMY_S_%s" in payload

    no_exec = build_payloads("deadbeef", "")
    assert all("; id;" not in payload for _, payload in no_exec)
    assert all("AIMY_E_deadbeef" not in payload for _, payload in no_exec)
    assert all("AIMY_S_deadbeef" not in payload for _, payload in no_exec)


def test_detect_template_with_random_arithmetic(site):
    detection = detect_template(site + "/ssti_any", "name", _session(), 5)
    assert detection["template_confirmed"] is True
    assert detection["product"] >= 113 * 113
    assert len(detection["hits"]) == 6
    for hit in detection["hits"]:
        assert hit["syntax"] in ("{{}}", "${}", "#{}", "<%=", "[[${")
        assert hit["product"] == detection["product"]


def test_check_jinja2_marker_rce(site):
    sess = _session()
    result = check(site + "/ssti_jinja", "name", sess=sess, timeout=5, exec_cmd="id")
    assert result["template_confirmed"] is True
    assert result["rce"] is True
    assert result["vulnerable"] is True
    assert result["engine"] == "jinja2"
    assert "uid=1000(aimy)" in result["command_output"]
    assert result["marker"].startswith("AIMY_S_")
    assert result["marker"] not in result["payload"]
    assert "os.popen" in result["payload"]
    assert result["confidence_score"] >= 0.9
    assert result["confidence"] == "confirmed"
    assert result["confidence_votes"]
    assert result["evidence"]


def test_check_engine_filter_alias_jinja(site):
    result = check(
        site + "/ssti_jinja", "name", sess=_session(), timeout=5, exec_cmd="id", engine="jinja"
    )
    assert result["rce"] is True
    assert result["engine"] == "jinja2"
    assert result["payloads_tried"] <= 4


def test_check_twig_rce_with_engine_filter(site):
    result = check(
        site + "/ssti_twig",
        "name",
        sess=_session(),
        timeout=5,
        exec_cmd="whoami",
        engine="twig",
    )
    assert result["rce"] is True
    assert result["engine"] == "twig"
    assert result["command_output"] == "aimy"
    assert "|map('system')" in result["payload"] or "|filter('system')" in result["payload"]
    assert result["marker"] not in result["payload"]


def test_check_freemarker_java_wrapper_rce(site):
    result = check(site + "/ssti_freemarker", "name", sess=_session(), timeout=5, exec_cmd="id")
    assert result["rce"] is True
    assert result["engine"] == "freemarker"
    assert "uid=1000(aimy)" in result["command_output"]
    assert "freemarker.template.utility.Execute" in result["payload"]
    assert "{echo," in result["payload"]
    assert result["payloads_tried"] >= 1


def test_check_ejs_default_marker_only(site):
    result = check(site + "/ssti_ejs", "name", sess=_session(), timeout=5, exec_cmd="")
    assert result["template_confirmed"] is True
    assert result["rce"] is True
    assert result["engine"] == "ejs"
    assert result["command_output"] == ""
    assert result["marker"].startswith("AIMY_S_")
    assert "execSync" in result["payload"]
    assert result["marker"] not in result["payload"]


def test_template_confirmed_but_no_rce(site):
    result = check(site + "/ssti_arith_only", "name", sess=_session(), timeout=5)
    assert result["template_confirmed"] is True
    assert result["vulnerable"] is True
    assert result["rce"] is False
    assert result["engine"] == "{{}}"
    assert result["payload"] is None
    assert result["payloads_tried"] >= 24
    assert result["confidence_score"] > 0


def test_clean_reflect_and_echo_eval_are_negative(site):
    sess = _session()
    for endpoint in ("/ssti_clean", "/ssti_reflect", "/ssti_echo_eval"):
        result = check(site + endpoint, "name", sess=sess, timeout=5, exec_cmd="id")
        assert result["vulnerable"] is False
        assert result["template_confirmed"] is False
        assert result["rce"] is False
        assert result["confidence_score"] == 0.0
