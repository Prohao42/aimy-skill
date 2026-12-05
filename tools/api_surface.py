"""OpenAPI/Swagger surface enumeration and unauthenticated-access checks.

``leak-scanner`` answers "is there a swagger UI here?".  The useful part comes
after that: pull the machine-readable spec, enumerate every operation, and ask
one question per operation -- *does this endpoint answer an anonymous caller
when the spec says it should not?*

The distinction that keeps this quiet is spec-declared security:

* operation has ``security`` (or inherits the document-level one) -> the vendor
  claims auth is required, so a 200 with real JSON from an anonymous session is
  a finding;
* operation declares no security -> public by design, reported as informational
  and never counted as a vulnerability.

Only JSON bodies count as exposure.  A 200 HTML login page, an empty object or
a redirect is not evidence.
"""

from __future__ import annotations

import json
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from tools.log_utils import get_logger
from tools.settings import settings

logger = get_logger("api_surface")

SPEC_PATHS: Tuple[str, ...] = (
    "/v3/api-docs",
    "/v2/api-docs",
    "/openapi.json",
    "/openapi.yaml",
    "/api-docs",
    "/swagger.json",
    "/api/openapi.json",
    "/swagger/v1/swagger.json",
)

# Methods worth asking anonymously; POST/PUT/PATCH need a body and would create
# state on a live target, so they are listed but not probed by default.
SAFE_METHODS = ("get", "head", "options")
WRITE_METHODS = ("post", "put", "patch", "delete")

_LOGIN_HINTS = ("login", "sign in", "signin", "unauthorized", "forbidden", "access denied")
_SAMPLE = {"integer": 1, "number": 1, "boolean": True, "string": "1"}


def _as_directory(url: str) -> str:
    """Strip query/fragment and guarantee a trailing slash.

    ``http://h/secure?x=1`` must join to ``http://h/secure/v3/api-docs``; a
    plain ``urljoin`` would treat ``/secure`` as a file name and climb to the
    host root, silently probing the wrong spec.
    """
    parsed = urlparse(url)
    path = parsed.path or "/"
    if not path.endswith("/"):
        path += "/"
    return "%s://%s%s" % (parsed.scheme, parsed.netloc, path)


def _absolute(base_url: str, path: str) -> str:
    if path.startswith("http"):
        return path
    # Keep any deployment prefix: a spec served under /secure must resolve
    # operations under /secure, not at the host root.
    return urljoin(_as_directory(base_url), path.lstrip("/"))


def find_spec(
    target: str, sess: Optional[requests.Session] = None, timeout: float = 10.0
) -> Tuple[Optional[str], Optional[dict]]:
    """Locate a machine-readable spec, either at ``target`` or a common path."""
    sess = sess or requests.Session()
    candidates: List[str] = []
    parsed = urlparse(target)
    if parsed.path.endswith((".json", ".yaml", ".yml")):
        candidates.append(target)
    else:
        roots = [target]
        if parsed.path and parsed.path != "/":
            # Also try the host root: many deployments expose the spec there
            # even when the app itself lives under a prefix.
            roots.append("%s://%s" % (parsed.scheme, parsed.netloc))
        for root in roots:
            candidates.extend(urljoin(_as_directory(root), path.lstrip("/")) for path in SPEC_PATHS)
        candidates.append(target)

    for candidate in candidates:
        try:
            resp = sess.get(candidate, timeout=timeout)
        except Exception as exc:
            logger.debug("spec probe %s: %s", candidate, exc)
            continue
        if resp.status_code != 200:
            continue
        try:
            data = json.loads(resp.text)
        except ValueError:
            continue
        if isinstance(data, dict) and ("paths" in data or "openapi" in data or "swagger" in data):
            return candidate, data
    return None, None


def _resolve_ref(spec: dict, node) -> dict:
    """Follow one level of ``$ref`` (enough for parameter/pathItem indirection)."""
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 5:
        ref = str(node.get("$ref") or "")
        if not ref.startswith("#/"):
            return {}
        current = spec
        for part in ref[2:].split("/"):
            if not isinstance(current, dict) or part not in current:
                return {}
            current = current[part]
        node = current
        seen += 1
    return node if isinstance(node, dict) else {}


_SPEC_SUFFIXES = (
    "/v3/api-docs",
    "/v2/api-docs",
    "/openapi.json",
    "/openapi.yaml",
    "/api-docs",
    "/swagger.json",
    "/api/openapi.json",
    "/swagger/v1/swagger.json",
)


def _spec_root(spec_url: str) -> str:
    """Directory the spec was served from.

    ``/secure/v3/api-docs`` -> ``http://host/secure`` so operations resolve
    under the deployment prefix; ``/v3/api-docs`` -> ``http://host``.
    """
    parsed = urlparse(spec_url)
    path = parsed.path or "/"
    for suffix in _SPEC_SUFFIXES:
        index = path.find(suffix)
        if index >= 0:
            prefix = path[:index]
            return "%s://%s%s" % (parsed.scheme, parsed.netloc, prefix)
    return urljoin(spec_url, ".").rstrip("/")


def _servers(spec: dict, base_url: str) -> str:
    servers = spec.get("servers") or []
    root = _spec_root(base_url)
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        return _absolute(root, str(servers[0]["url"]))
    base_path = spec.get("basePath") or ""
    if base_path:
        return _absolute(root, base_path)
    return root


def parse_operations(spec: dict, base_url: str) -> List[dict]:
    """Flatten a spec into one record per (path, method)."""
    root = _servers(spec, base_url)
    document_secured = bool(spec.get("security"))
    operations: List[dict] = []

    for path, path_item in (spec.get("paths") or {}).items():
        path_item = _resolve_ref(spec, path_item)
        shared = _resolve_ref(spec, path_item.get("parameters") or [])
        for method, operation in path_item.items():
            if method.lower() not in SAFE_METHODS + WRITE_METHODS:
                continue
            if not isinstance(operation, dict):
                continue
            secured = bool(operation.get("security", document_secured))
            if operation.get("security") == []:
                secured = False
            params = list(shared if isinstance(shared, list) else [])
            params += list(operation.get("parameters") or [])
            operations.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "url": _build_url(root, path, params),
                    "secured": secured,
                    "summary": operation.get("summary") or operation.get("operationId") or "",
                    "params": params,
                }
            )

    operations.sort(key=lambda op: (not op["secured"], op["path"]))
    return operations


def _build_url(root: str, path: str, params: list) -> str:
    resolved = path
    for param in params:
        if not isinstance(param, dict):
            continue
        if param.get("in") != "path":
            continue
        name = str(param.get("name") or "")
        if not name:
            continue
        schema = param.get("schema") or {}
        value = schema.get("example", schema.get("default"))
        if value is None:
            value = _SAMPLE.get(str(schema.get("type") or "string"), "1")
        resolved = resolved.replace("{%s}" % name, str(value)).replace(":%s" % name, str(value))
    return _absolute(root, resolved)


def _is_exposure(resp) -> bool:
    """A 200 with a non-trivial JSON body is the only accepted evidence."""
    if resp.status_code != 200:
        return False
    content_type = (resp.headers.get("Content-Type") or "").lower()
    if "json" not in content_type:
        return False
    body = (resp.text or "").strip()
    if len(body) <= 20 or body in ("{}", "[]", "null", '""'):
        return False
    lowered = body[:300].lower()
    return not any(hint in lowered for hint in _LOGIN_HINTS)


def check(
    url: str,
    sess: Optional[requests.Session] = None,
    timeout: float = 10.0,
    max_operations: int = 40,
    include_writes: bool = False,
) -> dict:
    """Find a spec, then probe each operation with a cookie-free session."""
    discover_sess = sess or requests.Session()
    spec_url, spec = find_spec(url, sess=discover_sess, timeout=timeout)
    result: dict = {
        "vulnerable": False,
        "type": "api_surface",
        "spec_url": spec_url,
        "operations_total": 0,
        "operations_tested": 0,
        "findings": [],
        "public": [],
        "protected": [],
        "errors": [],
        "notes": [],
    }
    if not spec:
        result["notes"].append("no OpenAPI/Swagger spec found")
        return result

    operations = parse_operations(spec, spec_url or url)
    result["operations_total"] = len(operations)

    methods = SAFE_METHODS + (WRITE_METHODS if include_writes else ())
    probe = [op for op in operations if op["method"].lower() in methods][:max_operations]
    result["operations_tested"] = len(probe)
    dropped = len(operations) - len(probe)
    if dropped:
        result["notes"].append("%d operations not probed (raise --max-operations)" % dropped)

    # Anonymous caller: a fresh session that shares transport settings only.
    anon = requests.Session()
    anon.trust_env = getattr(discover_sess, "trust_env", True)
    anon.verify = settings.verify_ssl

    for op in probe:
        try:
            resp = anon.request(op["method"], op["url"], timeout=timeout, allow_redirects=False)
        except Exception as exc:
            result["errors"].append(
                {"url": op["url"], "method": op["method"], "error": str(exc)[:120]}
            )
            continue

        exposed = _is_exposure(resp)
        entry = {
            "method": op["method"],
            "path": op["path"],
            "url": op["url"],
            "status": resp.status_code,
            "secured_in_spec": op["secured"],
            "summary": op["summary"],
        }
        if exposed and op["secured"]:
            result["findings"].append(dict(entry, type="unauth_access", severity="high"))
        elif exposed:
            result["public"].append(entry)
        else:
            result["protected"].append(entry)

    result["vulnerable"] = bool(result["findings"])
    result["confidence_score"] = 0.9 if result["findings"] else 0.0
    result["confidence"] = "high" if result["findings"] else "low"
    if result["findings"]:
        result["evidence"] = [
            "%s %s -> %d with anonymous session (spec declares auth)"
            % (item["method"], item["path"], item["status"])
            for item in result["findings"][:5]
        ]
    return result


__all__ = ["SPEC_PATHS", "SAFE_METHODS", "WRITE_METHODS", "find_spec", "parse_operations", "check"]
