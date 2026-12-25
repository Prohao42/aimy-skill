import base64
import http.server
import re
import threading
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from tools.lfi_rce import (
    LOG_PATHS,
    PEARCMD_PATHS,
    _extract_between,
    _path_variants,
    _php_payload,
    _signature_for,
    check,
    read_file,
    try_data_wrapper,
    try_expect,
    try_log_poison,
    try_pearcmd,
    try_proc_environ,
)

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": "[fonts]\r\nArial=arial.ttf\r\n[extensions]\r\n",
    "/custom.txt": "aimy custom secret file content\nsecond line\x01\n",
    "/proc/self/environ": "PATH=/usr/local/sbin:/usr/bin\x00DOCUMENT_ROOT=/var/www/html\x00",
}

STATE = {"log": "", "pear": {}}


def _lookup(path):
    for name, body in FILES.items():
        if path == name or path.endswith(name):
            return body
    return None


def _run_php(code):
    start = re.search(r"echo 'AIMY_S_'\.'([0-9a-f]+)';", code)
    if not start:
        return None
    tag = start.group(1)
    out = "AIMY_S_" + tag
    cmd_m = re.search(r"base64_decode\('([A-Za-z0-9+/=]+)'\)", code)
    if cmd_m:
        cmd = base64.b64decode(cmd_m.group(1)).decode()
        if cmd == "id":
            out += "uid=1000(aimy) gid=1000(aimy)\n"
        elif cmd:
            out += "out:" + cmd + "\n"
    end = re.search(r"echo 'AIMY_E_'\.'([0-9a-f]+)';", code)
    if end:
        out += "AIMY_E_" + end.group(1)
    return out


class _Server(http.server.BaseHTTPRequestHandler):
    strict = False

    def _send(self, code, body):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_include(self, endpoint, value):
        ua = self.headers.get("User-Agent", "")
        if "<?php" in ua:
            STATE["log"] = ua

        if endpoint == "/clean_read":
            return self._send(200, "plain static page without requested file " * 5)
        if endpoint == "/reflect":
            return self._send(200, "you sent: " + value)

        for target, code in STATE["pear"].items():
            if (
                value == target
                or value == target[:-4]
                or value.endswith(target[1:])
                or value.endswith(target[1:-4])
            ):
                return self._send(200, _run_php(code) or "pear static")

        if value.startswith("expect://") and endpoint in ("/lfi_expect", "/lfi"):
            rest = value[len("expect://") :]
            m = re.match(r"printf AIMY_S_%s ([0-9a-f]+)$", rest)
            if m:
                return self._send(200, "AIMY_S_" + m.group(1))
            if rest == "id":
                return self._send(200, "uid=1000(aimy)")
            return self._send(200, "ran:" + rest)

        if endpoint in ("/lfi", "/lfi_data", "/lfi_data_b64") and value.startswith(
            "data://text/plain;base64,"
        ):
            try:
                code = base64.b64decode(value.split(",", 1)[1]).decode()
            except Exception:
                return self._send(200, "bad data")
            out = _run_php(code)
            return self._send(200, out or "data static")

        if endpoint in ("/lfi", "/lfi_data_plain") and value.startswith("data://text/plain,"):
            out = _run_php(value.split(",", 1)[1])
            return self._send(200, out or "data plain static")

        if endpoint in ("/lfi_environ", "/lfi") and value.endswith("/proc/self/environ"):
            out = _run_php(ua) if "<?php" in ua else None
            return self._send(200, out or "PATH=/bin")

        if endpoint in ("/lfi_log", "/lfi") and value.endswith(tuple(LOG_PATHS)):
            out = _run_php(STATE["log"]) if STATE["log"] else None
            return self._send(200, out or "log static")

        if "pearcmd.php" in value and endpoint in ("/lfi_pearcmd", "/lfi"):
            if "config-create" in self.path:
                params = parse_qs(urlparse(self.path).query, keep_blank_values=True)
                key = next((k for k in params if "config-create" in k), "")
                m = re.search(r"(/tmp/aimy_[0-9a-f]+\.php)\s*$", key)
                if m:
                    target = m.group(1)
                    root = key[
                        key.index("config-create") + len("config-create") : m.start()
                    ].strip()
                    STATE["pear"][target] = root
            return self._send(200, "pearcmd static")

        if value.startswith("php://filter/"):
            if endpoint in ("/lfi_filter", "/lfi"):
                target = value.split("resource=", 1)[-1]
                body = _lookup(target)
                if body is not None:
                    return self._send(200, base64.b64encode(body.encode("latin-1")).decode())
            return self._send(200, "denied")

        if endpoint in ("/lfi_read", "/lfi"):
            body = _lookup(value)
            if body is not None:
                return self._send(200, body)
        if endpoint == "/lfi_read_traversal":
            if "../" in value:
                body = _lookup(value)
                if body is not None:
                    return self._send(200, body)
        return self._send(200, "static page no file " * 4)

    def do_GET(self):  # noqa: N815 - required by BaseHTTPRequestHandler
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        value = params.get("file", [""])[0]
        return self._handle_include(parsed.path, value)

    def log_message(self, *args):
        pass


@pytest.fixture()
def site():
    STATE["log"] = ""
    STATE["pear"].clear()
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


def test_helpers_path_variants_and_marker_split():
    variants = _path_variants("/etc/passwd")
    assert variants[0] == "/etc/passwd"
    assert "../../../etc/passwd" in variants
    assert "../../../../../../etc/passwd" in variants
    assert "../../../../../../../../../etc/passwd" in variants
    tag, code, pair = _php_payload("id")
    assert ("AIMY_S_" + tag) not in code
    assert ("AIMY_E_" + tag) not in code
    assert pair.startswith("AIMY_S_")
    start = "AIMY_S_" + tag
    end = "AIMY_E_" + tag
    assert _extract_between("aa" + start + "out" + end + "bb", start, end) == "out"
    assert _extract_between("no marker", start, end) is None


def test_signature_helpers():
    assert (
        _signature_for("/etc/passwd", "root:x:0:0:root:/root:/bin/bash")
        == "root:x:0:0:root:/root:/bin/bash"
    )
    assert _signature_for("/windows/win.ini", "[fonts]\nArial") == "[fonts]"
    assert _signature_for("/proc/self/environ", "\x00PATH=/bin") == "environ"
    assert _signature_for("/tmp/data", "plain bytes") is None


def test_read_direct_traversal(site):
    result = read_file(
        site + "/lfi_read_traversal", "file", "/etc/passwd", sess=_session(), timeout=5
    )
    assert result["vulnerable"] is True
    assert result["technique"] == "traversal"
    assert result["payload"].startswith("../../../etc/passwd")
    assert result["signature"].startswith("root:x:0:0")
    assert result["confidence_score"] >= 0.9


def test_read_win_ini_and_clean(site):
    win = read_file(site + "/lfi", "file", "/windows/win.ini", sess=_session(), timeout=5)
    assert win["vulnerable"] is True
    assert win["signature"] == "[fonts]"
    clean = read_file(site + "/clean_read", "file", "/etc/passwd", sess=_session(), timeout=5)
    assert clean["vulnerable"] is False
    assert clean["confidence_score"] == 0.0


def test_read_filter_base64_signature_and_generic(site):
    sess = _session()
    passwd = read_file(site + "/lfi_filter", "file", "/etc/passwd", sess=sess, timeout=5)
    assert passwd["vulnerable"] is True
    assert passwd["technique"] == "php_filter_base64"
    assert passwd["signature"].startswith("root:x:0:0")
    assert passwd["confidence_score"] >= 0.9

    custom = read_file(site + "/lfi_filter", "file", "/custom.txt", sess=sess, timeout=5)
    assert custom["vulnerable"] is True
    assert custom["technique"] == "php_filter_base64"
    assert custom["signature"] is None
    assert custom["confidence_score"] == 0.65
    assert "aimy custom secret" in custom["content"]


def test_read_filter_clean_endpoint(site):
    result = read_file(
        site + "/lfi_filter_clean", "file", "/etc/passwd", sess=_session(), timeout=5
    )
    assert result["vulnerable"] is False


def test_log_poison_rce(site):
    sess = _session()
    hit = try_log_poison(site + "/lfi_log", "file", sess=sess, timeout=5, exec_cmd="id")
    assert hit is not None
    assert hit["technique"] == "log_poison"
    assert "uid=1000(aimy)" in hit["command_output"]
    assert hit["marker"].startswith("AIMY_S_")
    assert hit["marker"] not in hit["payload"]

    result = check(site + "/lfi_log", "file", sess=sess, timeout=5, mode="log", exec_cmd="whoami")
    assert result["rce"] is True
    assert result["vulnerable"] is True
    assert "out:whoami" in result["command_output"]
    assert result["confidence"] in ("confirmed", "high")
    assert result["confidence_votes"]


def test_environ_rce(site):
    hit = try_proc_environ(site + "/lfi_environ", "file", sess=_session(), timeout=5, exec_cmd="id")
    assert hit is not None
    assert hit["technique"] == "proc_environ"
    assert "uid=1000(aimy)" in hit["command_output"]
    assert hit["marker"] not in hit["payload"]


def test_data_wrapper_base64_and_plain_fallback(site):
    sess = _session()
    b64 = try_data_wrapper(site + "/lfi_data_b64", "file", sess=sess, timeout=5, exec_cmd="id")
    assert b64 is not None
    assert b64["technique"] == "data_wrapper"
    assert b64["payload"].startswith("data://text/plain;base64,")
    assert "uid=1000(aimy)" in b64["command_output"]

    plain = try_data_wrapper(site + "/lfi_data_plain", "file", sess=sess, timeout=5, exec_cmd="id")
    assert plain is not None
    assert plain["technique"] == "data_wrapper"
    assert plain["payload"].startswith("data://text/plain,")
    assert "uid=1000(aimy)" in plain["command_output"]
    assert plain["marker"] not in plain["payload"]


def test_pearcmd_rce(site):
    sess = _session()
    hit = try_pearcmd(site + "/lfi_pearcmd", "file", sess=sess, timeout=5, exec_cmd="id")
    assert hit is not None
    assert hit["technique"] == "pearcmd"
    assert "uid=1000(aimy)" in hit["command_output"]
    assert hit["marker"].startswith("AIMY_S_")
    assert hit["marker"] not in hit["payload"]
    assert "/tmp/aimy_" in hit["payload"]


def test_expect_rce_probe_and_command(site):
    sess = _session()
    hit = try_expect(site + "/lfi_expect", "file", sess=sess, timeout=5, exec_cmd="id")
    assert hit is not None
    assert hit["technique"] == "expect_wrapper"
    assert hit["payload"] == "expect://id"
    assert hit["command_output"] == "uid=1000(aimy)"
    assert hit["marker"].startswith("AIMY_S_")

    plain = try_expect(site + "/lfi_expect", "file", sess=sess, timeout=5, exec_cmd="")
    assert plain is not None
    assert plain["payload"].startswith("expect://printf")
    assert plain["command_output"] == ""
    assert plain["marker"].startswith("AIMY_S_")


def test_check_auto_prefers_rce_and_read_mode_does_not(site):
    sess = _session()
    auto = check(site + "/lfi", "file", sess=sess, timeout=5, mode="auto", exec_cmd="id")
    assert auto["vulnerable"] is True
    assert auto["rce"] is True
    assert auto["technique"] == "log_poison"
    assert auto["read"]["technique"] == "traversal"
    assert "uid=1000(aimy)" in auto["command_output"]
    assert auto["confidence"] == "confirmed"

    only_read = check(site + "/lfi", "file", sess=sess, timeout=5, mode="read")
    assert only_read["vulnerable"] is True
    assert only_read["rce"] is False
    assert only_read["read"]["vulnerable"] is True

    only_data = check(
        site + "/lfi_data_b64", "file", sess=sess, timeout=5, mode="data", exec_cmd="id"
    )
    assert only_data["rce"] is True
    assert only_data["technique"] == "data_wrapper"
    assert only_data.get("read") is None


def test_check_reflection_and_clean_are_negative(site):
    sess = _session()
    for ep in ("/clean_read", "/reflect"):
        res = check(site + ep, "file", sess=sess, timeout=5, mode="auto", exec_cmd="id")
        assert res["vulnerable"] is False
        assert res["rce"] is False
        assert res["confidence_score"] == 0.0


def test_constants_cover_expected_logs_and_pears():
    assert "/var/log/nginx/access.log" in LOG_PATHS
    assert "/usr/share/php/pearcmd.php" in PEARCMD_PATHS
