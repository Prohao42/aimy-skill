"""Injection-point matrix: carry one payload in cookie / header / JSON / path.

Every detector in this toolkit funnels its payload through
``tools.http_client.build_url`` (GET) or ``Session.post(data={param: value})``
(form).  Neither can express "the same payload, but carried in a cookie, an
HTTP header, a JSON field or a path segment" -- which is exactly where DVWA's
high level, most real-world header-injection findings and every modern JSON
API live.

``injecting(session, point, param)`` temporarily rewrites outgoing requests so
that the detector's logical ``param`` lands in ``point`` instead.  Detector
code stays untouched, so the whole detector shelf gains the new surface at
once without touching the 90+ detectors.

Typical use::

    point = InjectionPoint(kind="cookie", name="id")
    with injecting(session, point, "id"):
        sql_injection.check(url, "id", sess=session)
"""

from __future__ import annotations

import contextlib
import json as _json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunparse

from tools.log_utils import get_logger

logger = get_logger("injection_points")

KINDS = ("query", "form", "json", "cookie", "header", "path")

# Headers that front-ends, WAFs and application frameworks routinely trust.
DEFAULT_HEADER_NAMES: Tuple[str, ...] = (
    "X-Forwarded-For",
    "X-Real-IP",
    "Client-IP",
    "X-Originating-IP",
    "Referer",
    "User-Agent",
    "Origin",
    "X-Forwarded-Host",
)

_URLENCODED_RE = re.compile(r"^[^\s{}\[\]]+=.*$", re.DOTALL)
_SAFE_SEGMENT = "'\"()*!;,-.@$=&+~|_[]{}"

# Cookie names worth guessing when the target never sets them.  A hidden
# ``is_admin``/``uid`` cookie read by the backend is a classic blind spot: the
# client only ever learns about it from the source, never from Set-Cookie.
COMMON_COOKIE_NAMES: Tuple[str, ...] = (
    "uid",
    "id",
    "user",
    "userid",
    "role",
    "is_admin",
    "debug",
)


@dataclass(frozen=True)
class InjectionPoint:
    """One concrete carrier for a payload.

    ``kind`` selects the carrier, ``name`` is the field/segment/header name and
    ``method`` records the HTTP verb the point was discovered on.  ``template``
    keeps the baseline body for ``json``/``form`` points so the request stays
    valid once the payload is moved in.
    """

    kind: str
    name: str
    method: str = "GET"
    template: Dict[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError("unknown injection point kind: %r" % (self.kind,))

    @property
    def label(self) -> str:
        return "%s:%s" % (self.kind, self.name)


def _path_segment_indexes(url: str) -> List[int]:
    """Return indexes of path segments that look like identifiers.

    Indexes address the raw ``path.split("/")`` list (empty leading segment
    included) so they line up with :func:`_inject_path`.
    """
    segments = (urlparse(url).path or "/").split("/")
    out: List[int] = []
    for index, segment in enumerate(segments):
        if not segment:
            continue
        if re.fullmatch(r"\d{1,10}", segment):
            out.append(index)
        elif re.fullmatch(r"[0-9a-fA-F-]{8,36}", segment):
            out.append(index)
        elif (
            "." not in segment
            and len(segment) <= 24
            and segment
            not in (
                "api",
                "admin",
                "index",
                "home",
                "login",
                "user",
            )
        ):
            out.append(index)
    return out


def enumerate_points(
    url: str,
    session=None,
    kinds: Optional[Sequence[str]] = None,
    header_names: Sequence[str] = DEFAULT_HEADER_NAMES,
    json_template: Optional[Dict[str, object]] = None,
    post_data: Optional[Dict[str, object]] = None,
    method: str = "GET",
    cookie_names: Optional[Sequence[str]] = None,
    guess_cookies: bool = True,
) -> List[InjectionPoint]:
    """Enumerate candidate injection points visible from a request/response pair.

    Ordering is deliberate: cheap, high-signal carriers first (query, real
    session cookies), then guessed cookie names, then headers, then path
    segments, so a ``max_points`` budget truncates the least likely surface.
    """
    wanted = set(kinds or KINDS)
    points: List[InjectionPoint] = []

    if "query" in wanted:
        query = parse_qs(urlparse(url).query, keep_blank_values=True)
        points.extend(InjectionPoint("query", name, method) for name in query)

    if "cookie" in wanted:
        discovered: List[str] = []
        if cookie_names:
            discovered.extend(cookie_names)
        elif session is not None:
            try:
                discovered.extend(session.cookies.keys())
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("cannot enumerate session cookies: %s", exc)
        if guess_cookies:
            discovered.extend(name for name in COMMON_COOKIE_NAMES if name not in discovered)
        points.extend(InjectionPoint("cookie", name, method) for name in discovered)

    if "header" in wanted:
        points.extend(InjectionPoint("header", name, method) for name in header_names)

    if "json" in wanted and json_template:
        points.extend(
            InjectionPoint("json", name, "POST", dict(json_template)) for name in json_template
        )

    if "form" in wanted and post_data:
        points.extend(InjectionPoint("form", name, "POST") for name in post_data)

    if "path" in wanted:
        points.extend(
            InjectionPoint("path", str(index), method) for index in _path_segment_indexes(url)
        )

    return points


def _decode_body(body) -> Optional[str]:
    if body is None:
        return None
    if isinstance(body, bytes):
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(body, str):
        return body
    return None


def _set_body(prepared, text: str) -> None:
    prepared.body = text
    prepared.headers["Content-Length"] = str(len(text.encode("utf-8")))


def _take_payload(prepared, param: str) -> Optional[str]:
    """Remove ``param`` from the outgoing request and return its value."""
    parsed = urlparse(prepared.url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    if param in query:
        value = query[param][0]
        rest = {k: v for k, v in query.items() if k != param}
        prepared.url = urlunparse(parsed._replace(query=urlencode(rest, doseq=True)))
        return value

    body = _decode_body(prepared.body)
    if not body or not _URLENCODED_RE.match(body):
        return None
    fields = parse_qs(body, keep_blank_values=True)
    if param not in fields:
        return None
    value = fields[param][0]
    rest = {k: v for k, v in fields.items() if k != param}
    _set_body(prepared, urlencode(rest, doseq=True) if rest else "")
    prepared.headers.pop("Content-Length", None)
    if rest:
        prepared.headers["Content-Length"] = str(len(urlencode(rest, doseq=True).encode("utf-8")))
    return value


def _clean_header(value: str) -> str:
    """Strip CR/LF so a header payload cannot corrupt the request framing."""
    return value.replace("\r", " ").replace("\n", " ")


def _set_cookie(prepared, name: str, value: str) -> None:
    raw = prepared.headers.get("Cookie", "") or ""
    items = [item.strip() for item in raw.split(";") if item.strip()]
    out: List[str] = []
    replaced = False
    for item in items:
        key = item.split("=", 1)[0].strip()
        if key == name:
            out.append("%s=%s" % (name, _clean_header(value)))
            replaced = True
        else:
            out.append(item)
    if not replaced:
        out.append("%s=%s" % (name, _clean_header(value)))
    prepared.headers["Cookie"] = "; ".join(out)


def _set_json(prepared, name: str, value: str, template: Dict[str, object]) -> None:
    payload: Dict[str, object] = dict(template or {})
    body = _decode_body(prepared.body)
    if body and body.strip().startswith("{"):
        try:
            parsed = _json.loads(body)
            if isinstance(parsed, dict):
                payload.update(parsed)
        except ValueError:
            pass
    payload[name] = value
    _set_body(prepared, _json.dumps(payload, ensure_ascii=False))
    prepared.headers["Content-Type"] = "application/json"


def _inject_path(url: str, index: int, value: str) -> str:
    """Replace path segment ``index`` (a real index into the split path)."""
    parsed = urlparse(url)
    segments = parsed.path.split("/")
    usable = [i for i, seg in enumerate(segments) if seg]
    if not usable:
        return url
    target = index if index in usable else usable[-1]
    segments[target] = quote(value, safe=_SAFE_SEGMENT)
    return urlunparse(parsed._replace(path="/".join(segments)))


def _place(prepared, point: InjectionPoint, payload: str) -> None:
    if point.kind == "query":
        parsed = urlparse(prepared.url)
        query = parse_qs(parsed.query, keep_blank_values=True)
        query[point.name] = [payload]
        prepared.url = urlunparse(parsed._replace(query=urlencode(query, doseq=True)))
    elif point.kind == "form":
        body = _decode_body(prepared.body) or ""
        fields = parse_qs(body, keep_blank_values=True) if body else {}
        fields[point.name] = [payload]
        _set_body(prepared, urlencode(fields, doseq=True))
        prepared.headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif point.kind == "cookie":
        _set_cookie(prepared, point.name, payload)
    elif point.kind == "header":
        prepared.headers[point.name] = _clean_header(payload)
    elif point.kind == "json":
        _set_json(prepared, point.name, payload, point.template)
    elif point.kind == "path":
        try:
            index = int(point.name)
        except (TypeError, ValueError):
            index = 0
        prepared.url = _inject_path(prepared.url, index, payload)


def rewrite(prepared, point: InjectionPoint, param: str):
    """Move ``param``'s value in ``prepared`` to ``point``. Returns the request."""
    payload = _take_payload(prepared, param)
    if payload is None:
        return prepared
    _place(prepared, point, payload)
    return prepared


def _make_send(original, point: InjectionPoint, param: str):
    def send(request, **kwargs):
        try:
            request = rewrite(request, point, param)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("injection point %s rewrite failed: %s", point.label, exc)
        return original(request, **kwargs)

    return send


@contextlib.contextmanager
def injecting(session, point: InjectionPoint, param: str):
    """Temporarily redirect ``param`` to ``point`` for every request of ``session``."""
    original = session.send
    session.send = _make_send(original, point, param)
    try:
        yield session
    finally:
        session.send = original


__all__ = [
    "KINDS",
    "DEFAULT_HEADER_NAMES",
    "InjectionPoint",
    "enumerate_points",
    "injecting",
    "rewrite",
]
