import base64
import email
import email.policy
import hashlib
import hmac
import json
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse

# Stored-XSS lab state (per-process; bench starts a fresh server).
_STORED: list = []
_CLEAN_STORED: list = []
# Stored-SSTI lab state.
_SSTI_STORED: list = []
_SSTI_CLEAN: list = []
# Upload lab state: filename -> bytes.
_UPLOADS: dict = {}
_PHP_EXT = (".php", ".phtml", ".php5", ".pht")

_ARITH = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")


def _parse_multipart(content_type, body):
    """Return {field_name: {filename, data}} for a multipart/form-data body."""
    raw = b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body
    message = email.message_from_bytes(raw, policy=email.policy.default)
    fields = {}
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        payload = part.get_payload(decode=True) or b""
        fields[name] = {"filename": part.get_filename(), "data": payload}
    return fields


def _run_php_like(data, query):
    """Pretend a stored .php file executes: honour the echo probe only."""
    text = data.decode("utf-8", errors="replace")
    assembled = re.search(r"echo\s+'([^']*)'\.'([^']*)'\.'([^']*)'", text)
    marker = "".join(assembled.groups()) if assembled else ""
    command = parse_qs(query).get("c", [""])[0]
    if command.startswith("echo "):
        return command[5:]
    if marker:
        return marker
    return "executed"


def _render_arith(text):
    """Minimal jinja-style evaluator so stored paths can be proven exploitable."""
    return _ARITH.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), text)


def _run_php_marker(code):
    """Simulate executing one of the PHP marker payloads used by lfi-rce."""
    start_m = re.search(r"echo 'AIMY_S_'\.'([0-9a-f]+)'", code)
    if not start_m:
        return None
    out = "AIMY_S_" + start_m.group(1)
    cmd_m = re.search(r"base64_decode\('([A-Za-z0-9+/=]+)'\)", code)
    if cmd_m:
        try:
            cmd = base64.b64decode(cmd_m.group(1)).decode("utf-8", errors="replace")
        except Exception:
            cmd = ""
        if cmd:
            out += "\nuid=1000(aimy)\n"
    end_m = re.search(r"echo 'AIMY_E_'\.'([0-9a-f]+)'", code)
    if end_m:
        out += "AIMY_E_" + end_m.group(1)
    return out


def _lfi_rce_body(value):
    code = value
    if value.startswith("data://text/plain;base64,"):
        try:
            code = base64.b64decode(value.split(",", 1)[1]).decode("utf-8", errors="replace")
        except Exception:
            return "not found"
    elif value.startswith("data://text/plain,"):
        code = value.split(",", 1)[1]
    if "echo 'AIMY_S_'" in code:
        return _run_php_marker(code)
    if value.startswith("expect://"):
        cmd = value[len("expect://") :]
        if cmd.startswith("printf AIMY_S_%s "):
            return "AIMY_S_" + cmd.rsplit(" ", 1)[-1]
        if cmd == "id":
            return "uid=1000(aimy)"
        return "ran:" + cmd
    if "etc/passwd" in value:
        return "root:x:0:0:root:/root:/bin/bash"
    return "not found"


def _extract_marker_command(text):
    m = re.search(r"printf AIMY_S_%s [0-9a-f]+", text)
    if not m:
        return None
    tail = text[m.start() :]
    end = re.search(r"printf AIMY_E_%s [0-9a-f]+", tail)
    if end:
        return tail[: end.end()]
    return m.group(0)


def _run_marker_command(command):
    start = re.search(r"printf AIMY_S_%s ([0-9a-f]+)", command)
    if not start:
        return None
    out = "AIMY_S_" + start.group(1)
    for part in (p.strip() for p in command.split(";")):
        if not part or part.startswith("printf AIMY_S_%s ") or part.startswith("printf AIMY_E_%s "):
            continue
        if part == "id":
            out += "\nuid=1000(aimy)\n"
        elif part == "whoami":
            out += "\naimy\n"
        else:
            out += "\nout:" + part + "\n"
    end = re.search(r"printf AIMY_E_%s ([0-9a-f]+)", command)
    if end:
        out += "AIMY_E_" + end.group(1)
    return out


_ARITH_PROBES = (
    r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}",
    r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}",
    r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}",
    r"<%=\s*(\d+)\s*\*\s*(\d+)\s*%>",
)


def _ssti_rce_body(value):
    for pat in _ARITH_PROBES:
        m = re.search(pat, value)
        if m:
            return "Result: " + str(int(m.group(1)) * int(m.group(2)))
    wrapped = re.search(r"echo,([A-Za-z0-9+/=]+)\}\|\{base64,-d\}\|\{bash\}", value)
    if wrapped:
        try:
            decoded = base64.b64decode(wrapped.group(1)).decode("utf-8", errors="replace")
        except Exception:
            decoded = ""
        command = _extract_marker_command(decoded)
    else:
        command = _extract_marker_command(value)
    if command:
        return _run_marker_command(command)
    return "Hello"


# Hardened lab: 25 endpoints (DVWA-style + obfuscation/context/POST contracts)
# /sqli_error   : error-based SQLi (MySQL)
# /sqli_bool    : boolean-blind SQLi
# /sqli_union   : union injectable, 3 cols, reflects col2, tables/cols/rows
# /sqli_post    : error-based SQLi in form POST body
# /xss_reflect  : reflected XSS (raw echo)
# /xss_attr     : reflected XSS inside HTML attribute value
# /xss_js       : reflected XSS inside <script> string
# /xss_post     : reflected XSS in form POST body
# /cmdi         : command injection (id output)
# /ssti         : SSTI ({{7*7}} -> 49)
# /ssti_alt     : SSTI only for ${7*7}/#{7*7} (alt engine, {{ }} blocked)
# /lfi          : LFI (etc/passwd)
# /lfi_hardened : plain ../ filtered, only ....// or %2f encoding works
# /nosql        : NoSQLi $where oracle (JSON POST)
# /nosqli_get   : NoSQLi operator injection via GET param
# /ssrf         : server-side fetch simulation returning cloud metadata
# /jwt_weak     : JWT signed with weak secret in page body
# /deser        : PHP unserialize error on POST body
# /clean_sqli   : parameterized query (NOT injectable)
# /clean_xss    : HTML-escaped echo (NOT injectable)
# /clean_attr   : attribute context but escaped (NOT injectable)
# /clean_ssti   : literal echo, never evaluates (NOT injectable)
# /clean_ssrf   : fetch failures only (NOT SSRF)
# /jwt_clean    : JWT signed with a strong secret (NOT vulnerable)
# /clean_deser  : normal response for serialized payloads (NOT vulnerable)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt_token(secret: str) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps({"sub": "admin", "role": "admin"}).encode())
    signature = hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    return "%s.%s.%s" % (header, payload, _b64(signature))


class H(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = urlparse(self.path).path
        q = parse_qs(urlparse(self.path).query)
        v = q.get(
            "id", q.get("q", q.get("cmd", q.get("name", q.get("file", q.get("url", ["7"])))))
        )[0]

        if p in ("/", "/index"):
            return self._send(
                200,
                "<html><body>"
                '<a href="/sqli_cookie?id=1">item</a>'
                '<a href="/sqli_header?id=1">geo</a>'
                '<a href="/sqli_error?id=1">product</a>'
                '<form action="/xss_reflect" method="GET"><input name="q"></form>'
                "</body></html>",
            )

        # --- OpenAPI surface lab: one spec with an over-permissive operation,
        # one spec where every operation is really protected ---
        if p == "/v3/api-docs":
            return self._send_json(
                {
                    "openapi": "3.0.0",
                    "info": {"title": "lab", "version": "1"},
                    "paths": {
                        "/api/users/{id}": {
                            "get": {
                                "security": [{"bearer": []}],
                                "parameters": [
                                    {"name": "id", "in": "path", "schema": {"type": "integer"}}
                                ],
                            }
                        },
                        "/api/public/status": {"get": {"summary": "health"}},
                        "/api/admin": {"get": {"security": [{"bearer": []}]}},
                    },
                }
            )
        if p == "/secure/v3/api-docs":
            return self._send_json(
                {
                    "openapi": "3.0.0",
                    "info": {"title": "lab-secure", "version": "1"},
                    "paths": {
                        "/api/users/{id}": {
                            "get": {
                                "security": [{"bearer": []}],
                                "parameters": [
                                    {"name": "id", "in": "path", "schema": {"type": "integer"}}
                                ],
                            }
                        }
                    },
                }
            )
        if p.startswith("/api/users/"):
            return self._send_json({"id": 1, "email": "lab@example.com", "role": "admin"})
        if p == "/api/public/status":
            return self._send_json({"status": "ok", "version": "1.2.3"})
        if p == "/api/admin":
            return self._send_json({"error": "unauthorized"}, code=401)
        if p == "/secure/api/users/1":
            return self._send_json({"error": "unauthorized"}, code=401)

        if p == "/sqli_error":
            if "'" in v:
                return self._send(500, "You have an error in your SQL syntax near '' at line 1")
            if "EXTRACTVALUE" in v:
                return self._send(500, "XPATH syntax error: '~root@localhost'")
            return self._send(200, "Product page")

        if p == "/sqli_bool":
            if re.search(r"1\s*=\s*2|'2'", v):
                return self._send(200, "<html>No products found</html>")
            return self._send(200, "<html>" + "x" * 300 + "Product 7</html>")

        if p == "/sqli_union":
            if "RFLCT_" in v:
                m = re.search(r"'RFLCT_(\d+)'", v)
                return self._send(200, "<html>RFLCT_%s</html>" % m.group(1))
            if "GROUP_CONCAT(COLUMN_NAME)" in v:
                return self._send(200, "<html>id,username,password</html>")
            if "CONCAT_WS" in v:
                return self._send(200, "<html>1|admin|s3cret</html>")
            if "GROUP_CONCAT(TABLE_NAME)" in v:
                return self._send(200, "<html>users,orders</html>")
            if "DATABASE()" in v:
                return self._send(200, "<html>shopdb</html>")
            m = re.search(r"ORDER BY (\d+)", v)
            if m:
                return self._send(
                    500 if int(m.group(1)) > 3 else 200,
                    "Unknown column 'x' in 'order clause'"
                    if int(m.group(1)) > 3
                    else "<html>normal</html>",
                )
            if "UNION SELECT NULL,NULL,NULL" in v:
                return self._send(200, "<html>normal</html>")
            if "UNION SELECT" in v:
                return self._send(
                    500, "The used SELECT statements have a different number of columns"
                )
            return self._send(200, "<html>page</html>")

        if p == "/xss_reflect":
            return self._send(200, "<html><body>Hello " + v + "</body></html>")

        if p == "/xss_attr":
            return self._send(200, '<html><input value="' + v + '"></html>')

        if p == "/xss_js":
            return self._send(200, "<html><script>var a='" + v + "';</script></html>")

        if p == "/cmdi":
            if re.search(r"id|whoami", v):
                return self._send(200, "uid=1000(user) gid=1000(user) groups=1000(user)")
            return self._send(200, "input received")

        if p == "/ssti":
            if "7*7" in v:
                return self._send(200, "Result: 49")
            return self._send(200, "Hello")

        if p == "/ssti_rce":
            return self._send(200, _ssti_rce_body(v))

        if p == "/clean_ssti_rce":
            return self._send(200, "Hello")

        if p == "/ssti_alt":
            if "${7*7}" in v or "#{7*7}" in v:
                return self._send(200, "Result: 49")
            if "{{" in v:
                return self._send(200, "blocked")
            return self._send(200, "Hello")

        if p == "/lfi":
            if "etc/passwd" in v:
                return self._send(200, "root:x:0:0:root:/root:/bin/bash")
            return self._send(200, "not found")

        if p == "/lfi_rce":
            return self._send(200, _lfi_rce_body(v))

        if p == "/clean_lfi_rce":
            return self._send(200, "not found")

        if p == "/lfi_hardened":
            raw_q = urlparse(self.path).query.lower()
            encoded = "%2f" in raw_q or "%252f" in raw_q
            if "etc/passwd" in v and ("....//" in v or encoded):
                return self._send(200, "root:x:0:0:root:/root:/bin/bash")
            return self._send(200, "not found")

        if p == "/nosql":
            return self._send(200, "normal")

        # --- carrier matrix lab: the vulnerable value never comes from the query ---
        if p == "/sqli_cookie":
            raw_cookie = self.headers.get("Cookie", "") or ""
            m = re.search(r"(?:^|;\s*)uid=([^;]*)", raw_cookie)
            cookie_val = unquote(m.group(1)) if m else ""
            if "'" in cookie_val:
                return self._send(500, "You have an error in your SQL syntax near '' at line 1")
            return self._send(200, "Welcome back")

        if p == "/sqli_header":
            xff = self.headers.get("X-Forwarded-For", "") or ""
            if "'" in xff:
                return self._send(500, "You have an error in your SQL syntax near '' at line 1")
            return self._send(200, "geo: unknown")

        if p == "/clean_cookie":
            return self._send(200, "Welcome back")

        if p == "/redirect":
            nxt = q.get("next", q.get("url", [""]))[0]
            if "evil.com" in nxt:
                self.send_response(302)
                self.send_header("Location", nxt)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._send(200, "ok")

        if p == "/clean_redirect":
            return self._send(200, "ok")

        if p.startswith("/uploads/"):
            name = unquote(p[len("/uploads/") :])
            data = _UPLOADS.get(name)
            if data is None:
                return self._send(404, "not found")
            if name.lower().endswith(_PHP_EXT):
                return self._send(200, _run_php_like(data, urlparse(self.path).query))
            return self._send(200, data.decode("utf-8", errors="replace"))

        if p == "/redirect_cookie":
            raw_cookie = self.headers.get("Cookie", "") or ""
            m = re.search(r"(?:^|;\s*)next=([^;]*)", raw_cookie)
            nxt = unquote(m.group(1)) if m else ""
            if "evil.com" in nxt:
                self.send_response(302)
                self.send_header("Location", nxt)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._send(200, "ok")

        if p == "/xss_store":
            return self._send(
                200,
                "<html><body>"
                + "".join("<div>%s</div>" % item for item in _STORED)
                + "</body></html>",
            )

        if p == "/clean_store":
            return self._send(
                200,
                "<html><body>"
                + "".join("<div>%s</div>" % escape(item, quote=True) for item in _CLEAN_STORED)
                + "</body></html>",
            )

        if p == "/ssti_store":
            return self._send(
                200,
                "<html><body>"
                + "".join("<div>%s</div>" % _render_arith(item) for item in _SSTI_STORED)
                + "</body></html>",
            )

        if p == "/clean_store_ssti":
            return self._send(
                200,
                "<html><body>"
                + "".join("<div>%s</div>" % item for item in _SSTI_CLEAN)
                + "</body></html>",
            )

        if p == "/nosqli_get":
            if "$ne" in v or "$gt" in v or "$regex" in v:
                return self._send(200, "x" * 120 + "operator-bypass")
            return self._send(200, "x")

        if p == "/ssrf":
            if any(
                marker in v
                for marker in ("169.254.169.254", "metadata.google.internal", "etc/passwd")
            ):
                return self._send(200, "ami-id: ami-0123456789abcdef0\ninstance-id: i-lab")
            return self._send(200, "fetch failed: connection refused")

        if p == "/clean_ssrf":
            return self._send(200, "fetch failed: connection refused")

        if p == "/jwt_weak":
            return self._send(200, json.dumps({"token": _jwt_token("secret")}))

        if p == "/jwt_clean":
            return self._send(
                200, json.dumps({"token": _jwt_token("v3ry-strong-lab-secret-not-guessable")})
            )

        if p == "/clean_sqli":
            # parameterized: input is data, never SQL
            return self._send(200, "Search results for: " + v[:20])

        if p == "/clean_xss":
            # escaped output
            esc = v.replace("<", "&lt;").replace(">", "&gt;")
            return self._send(200, "<html><body>" + esc + "</body></html>")

        if p == "/clean_attr":
            esc = (
                v.replace("&", "&amp;")
                .replace('"', "&quot;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )
            return self._send(200, '<html><input value="' + esc + '"></html>')

        if p == "/clean_ssti":
            return self._send(200, "Literal template text: " + v[:40])

        return self._send(200, "ok")

    def do_POST(self):
        p = urlparse(self.path).path
        raw_body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = raw_body.decode("utf-8", errors="replace")

        if p in ("/upload", "/upload_strict"):
            content_type = self.headers.get("Content-Type") or ""
            if "multipart/form-data" not in content_type:
                return self._send_json({"error": "multipart required"}, code=400)
            fields = _parse_multipart(content_type, raw_body)
            item = fields.get("file") or next(iter(fields.values()), None)
            if not item or not item.get("filename"):
                return self._send_json({"error": "no file"}, code=400)
            name = os.path.basename(item["filename"])
            if p == "/upload_strict" and not name.lower().endswith((".jpg", ".jpeg", ".png")):
                return self._send_json({"error": "only images allowed"}, code=403)
            _UPLOADS[name] = item["data"]
            return self._send_json({"url": "/uploads/%s" % name, "status": "ok"})

        if p == "/sqli_post":
            q = parse_qs(body)
            v = q.get("id", [""])[0]
            if "'" in v:
                return self._send(500, "You have an error in your SQL syntax near '' at line 1")
            return self._send(200, "Product page")

        if p == "/xss_post":
            q = parse_qs(body)
            v = q.get("q", [""])[0]
            return self._send(200, "<html><body>Hello " + v + "</body></html>")

        if p == "/deser":
            values = " ".join(value for values in parse_qs(body).values() for value in values)
            if "O:" in values or "a:1:" in values:
                return self._send(
                    500,
                    "PHP Fatal error: Uncaught Error: "
                    "unserialize(): Error at offset 0; __PHP_Incomplete_Class",
                )
            return self._send(200, "ok")

        if p == "/clean_deser":
            return self._send(200, "ok")

        if p == "/xss_store":
            _STORED.append(parse_qs(body).get("comment", [""])[0])
            return self._send(200, "saved")

        if p == "/clean_store":
            _CLEAN_STORED.append(parse_qs(body).get("comment", [""])[0])
            return self._send(200, "saved")

        if p == "/ssti_store":
            _SSTI_STORED.append(parse_qs(body).get("name", [""])[0])
            return self._send(200, "saved")

        if p == "/clean_store_ssti":
            _SSTI_CLEAN.append(parse_qs(body).get("name", [""])[0])
            return self._send(200, "saved")

        if p == "/nosql":
            try:
                payload = json.loads(body or "{}").get("id", {})
            except Exception:
                payload = {}
            if isinstance(payload, dict) and "$where" in payload:
                cond = payload["$where"]
                if cond == "true":
                    return self._send(200, "x" * 100 + "row")
                if cond == "false":
                    return self._send(200, "x")
                mm = re.search(r"charCodeAt\((\d+)\)>(\d+)", cond)
                if mm:
                    pos, gt = int(mm.group(1)), int(mm.group(2))
                    ch = ord("admin"[pos]) if pos < len("admin") else 0
                    if ch > gt:
                        return self._send(200, "x" * 100 + "row")
                return self._send(200, "x")
            return self._send(200, "x" * 100 + "json-op")
        return self._send(200, "ok")

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", 18774), H).serve_forever()
