"""Surface matrix: crawl a site, then run the injection-point matrix on every
parameter it exposes.

``pointscan`` answers "is *this* parameter injectable through *any* carrier?".
On a real target that question has to be asked hundreds of times, and nobody
enumerates them by hand.  This module closes that gap:

    crawl  ->  endpoints / forms / query params  ->  (url, param, method)
           ->  point_scan.scan(...)  ->  findings tagged with point + carrier

Budget is explicit at both levels (``max_endpoints`` surface points, then
``max_points`` carriers per point) because the product of the two decides the
request count, and a crawl can surface thousands of parameters.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence
from urllib.parse import parse_qs, urlparse

import requests

from tools import crawler, point_scan
from tools.log_utils import get_logger
from tools.settings import settings

logger = get_logger("surface_matrix")

DEFAULT_CLASSES: Sequence[str] = ("sqli", "xss")
# Parameter names that usually reach a query/identifier sink.
_ID_LIKE = (
    "id",
    "uid",
    "pid",
    "cid",
    "gid",
    "oid",
    "tid",
    "userid",
    "user_id",
    "order",
    "orderid",
    "page",
    "num",
    "index",
    "item",
    "product",
    "article",
    "file",
    "path",
    "url",
)
_TEXT_LIKE = ("q", "s", "kw", "keyword", "search", "name", "title", "comment", "msg", "content")


@dataclass
class SurfacePoint:
    url: str
    param: str
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    source: str = "crawl"

    @property
    def label(self) -> str:
        return "%s %s" % (self.method, self.param)


def _priority(point: SurfacePoint) -> int:
    """Lower runs first: identifier-ish params reach SQL/OS sinks most often."""
    name = (point.param or "").lower()
    if name in _ID_LIKE or name.endswith("id"):
        return 0
    if name in _TEXT_LIKE:
        return 1
    if point.method != "GET":
        return 2
    return 3


def _dedupe(points: Iterable[SurfacePoint]) -> List[SurfacePoint]:
    seen = set()
    out: List[SurfacePoint] = []
    for point in points:
        key = (point.url, point.param, point.method)
        if key in seen or not point.param:
            continue
        seen.add(key)
        out.append(point)
    return out


def discover(
    target: str,
    sess: Optional[requests.Session] = None,
    timeout: float = 10.0,
    max_pages: int = 20,
    max_depth: int = 2,
) -> Dict:
    """Crawl the target and return candidate (url, param, method) points."""
    data = crawler.crawl(
        target,
        max_depth=max_depth,
        max_pages=max_pages,
        sess=sess,
        timeout=timeout,
    )

    points: List[SurfacePoint] = []

    for info in (data.get("endpoints") or {}).values():
        url = info.get("url") or ""
        for name in info.get("params") or []:
            points.append(SurfacePoint(url=url, param=name, source="endpoint"))
        # An endpoint without recorded params still exposes its own query keys.
        for name in parse_qs(urlparse(url).query, keep_blank_values=True):
            points.append(SurfacePoint(url=url, param=name, source="endpoint_query"))

    for form in data.get("forms") or []:
        action = form.get("action") or target
        method = (form.get("method") or "GET").upper()
        inputs = form.get("inputs") or []
        names = [item if isinstance(item, str) else item.get("name") for item in inputs]
        names = [n for n in names if n]
        for name in names:
            points.append(
                SurfacePoint(
                    url=action,
                    param=name,
                    method=method if method in ("GET", "POST") else "POST",
                    params=names,
                    source="form",
                )
            )

    for url in data.get("urls") or []:
        for name in parse_qs(urlparse(url).query, keep_blank_values=True):
            points.append(SurfacePoint(url=url, param=name, source="url"))

    points = _dedupe(points)
    points.sort(key=_priority)

    summary = dict(data.get("summary") or {})
    summary["surface_points"] = len(points)
    return {"points": points, "summary": summary, "crawl": data}


def run(
    target: str,
    sess: Optional[requests.Session] = None,
    classes: Optional[Sequence[str]] = None,
    kinds: Optional[Sequence[str]] = None,
    timeout: float = 10.0,
    max_endpoints: int = 15,
    max_points: int = 6,
    max_pages: int = 20,
    max_findings: int = 50,
    per_point_timeout: float = 120.0,
) -> dict:
    """Discover the surface, then run the carrier matrix over it."""
    sess = sess or requests.Session()
    if not getattr(sess, "verify", None) and settings.verify_ssl:
        sess.verify = True

    surfaces = discover(target, sess=sess, timeout=timeout, max_pages=max_pages)
    points: List[SurfacePoint] = surfaces["points"]
    selected = points[:max_endpoints]

    findings: List[dict] = []
    errors: List[dict] = []
    tested_points = 0
    notes: List[str] = []

    dropped = len(points) - len(selected)
    if dropped:
        notes.append("%d surface points not tested (raise --max-endpoints)" % dropped)

    for point in selected:
        tested_points += 1
        try:
            result = point_scan.scan(
                point.url,
                param=point.param,
                classes=list(classes or DEFAULT_CLASSES),
                kinds=list(kinds) if kinds else None,
                sess=sess,
                timeout=min(timeout, per_point_timeout),
                max_points=max_points,
                max_findings=max_findings,
            )
        except Exception as exc:
            logger.debug("surface point %s failed: %s", point.label, exc)
            errors.append({"url": point.url, "param": point.param, "error": str(exc)[:200]})
            continue

        for finding in result.get("findings") or []:
            finding["url"] = point.url
            finding["param"] = point.param
            finding["method"] = point.method
            finding["source"] = point.source
            findings.append(finding)

        if len(findings) >= max_findings:
            notes.append("finding cap reached (%d)" % max_findings)
            break

    return {
        "target": target,
        "surface": {
            "points_found": len(points),
            "points_tested": tested_points,
            "sources": sorted({p.source for p in points}),
            "crawl": surfaces["summary"],
        },
        "findings": findings,
        "errors": errors,
        "notes": notes,
        "summary": {
            "vulnerable": len(findings),
            "hit_points": sorted({"%s:%s" % (f["param"], f["point"]) for f in findings}),
            "by_class": _count_by(findings, "class"),
            "by_carrier": _count_by(findings, "point_kind"),
        },
    }


def _count_by(items: List[dict], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        value = item.get(key) or "unknown"
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def _split(value) -> Optional[List[str]]:
    if value is None:
        return None
    if isinstance(value, str):
        items = [part.strip() for part in value.replace(",", " ").split()]
        return [item for item in items if item] or None
    return list(value)


def check(
    url: str,
    param: Optional[str] = None,
    sess=None,
    timeout: float = 10.0,
    classes=None,
    points=None,
    max_endpoints: int = 15,
    max_points: int = 6,
    max_pages: int = 20,
) -> dict:
    """CLI entry point (comma-separated lists accepted)."""
    return run(
        url,
        sess=sess,
        classes=_split(classes),
        kinds=_split(points),
        timeout=timeout,
        max_endpoints=max_endpoints,
        max_points=max_points,
        max_pages=max_pages,
    )


__all__ = [
    "SurfacePoint",
    "DEFAULT_CLASSES",
    "discover",
    "run",
    "check",
]
