"""Injection-point matrix scanning.

One vulnerable parameter is rarely reachable from a single carrier.  A login
form's ``id`` shows up in the query string, in a cookie, in a JSON body, in a
path segment and in half a dozen headers that proxies trust by default.  The
single-point detectors each understand exactly one carrier; this module
crosses them:

    classes (sqli / xss / ssti / cmdi / lfi / nosqli)
        x
    points  (query / form / json / cookie / header / path)

Every combination runs the existing detector unchanged through
``injection_points.injecting``, so a hit reports both *what* and *where*.
"""

from __future__ import annotations

import importlib
from typing import Dict, List, Optional, Sequence
from urllib.parse import parse_qs, urlparse

import requests

from tools.injection_points import (
    DEFAULT_HEADER_NAMES,
    InjectionPoint,
    enumerate_points,
    injecting,
)
from tools.log_utils import get_logger
from tools.settings import settings

logger = get_logger("point_scan")

DETECTORS: Dict[str, str] = {
    "sqli": "tools.sql_injection",
    "xss": "tools.xss_detector",
    "ssti": "tools.ssti_detector",
    "cmdi": "tools.cmdi_detector",
    "lfi": "tools.lfi_scanner",
    "nosqli": "tools.nosqli_detector",
    "open_redirect": "tools.open_redirect",
}

DEFAULT_CLASSES: Sequence[str] = ("sqli", "xss", "ssti", "cmdi", "lfi", "nosqli")

# Detectors whose payload is echoed back into the page are the most sensitive to
# carrier choice; run them first so a broken point fails fast and cheap.
CLASS_COST = {"xss": 1, "open_redirect": 1, "sqli": 2, "ssti": 2, "nosqli": 2, "cmdi": 3, "lfi": 3}


def _call_detector(cls: str, url: str, param: str, sess, timeout: float) -> dict:
    module_name = DETECTORS.get(cls)
    if not module_name:
        raise ValueError("unknown detector class: %s" % cls)
    module = importlib.import_module(module_name)
    func = getattr(module, "check", None)
    if func is None:
        raise ValueError("detector %s has no check()" % module_name)
    return func(url, param, sess=sess, timeout=timeout)


def _normalize(cls: str, point: InjectionPoint, result: Optional[dict]) -> dict:
    result = result or {}
    findings = result.get("findings") or []
    nested_type = findings[0].get("type") if findings and isinstance(findings[0], dict) else None
    return {
        "class": cls,
        "point": point.label,
        "point_kind": point.kind,
        "vulnerable": bool(result.get("vulnerable")),
        "type": result.get("type") or nested_type,
        "vector": result.get("vector") or result.get("payload"),
        "engine": result.get("engine"),
        "dbms": result.get("dbms"),
        "evidence": list(result.get("evidence") or [])[:5],
        "confidence": result.get("confidence"),
        "confidence_score": result.get("confidence_score", 0.0) or 0.0,
    }


def _first_query_param(url: str) -> Optional[str]:
    query = parse_qs(urlparse(url).query, keep_blank_values=True)
    for name in query:
        return name
    return None


def scan(
    url: str,
    param: Optional[str] = None,
    classes: Optional[Sequence[str]] = None,
    points: Optional[Sequence[InjectionPoint]] = None,
    kinds: Optional[Sequence[str]] = None,
    sess: Optional[requests.Session] = None,
    timeout: float = 10.0,
    header_names: Optional[Sequence[str]] = None,
    json_template: Optional[Dict[str, object]] = None,
    max_points: int = 40,
    max_findings: int = 50,
    guess_cookies: bool = True,
) -> dict:
    """Run every (detector class, injection point) pair and collect the hits."""
    sess = sess or requests.Session()
    if not getattr(sess, "verify", None) and settings.verify_ssl:
        sess.verify = True

    param = param or _first_query_param(url)
    if not param:
        return {
            "url": url,
            "param": None,
            "matrix": {"tested": 0, "vulnerable": 0, "points": []},
            "findings": [],
            "errors": [],
            "notes": ["no query parameter found; pass --param explicitly"],
        }

    selected_classes = [c for c in (classes or DEFAULT_CLASSES) if c in DETECTORS]
    unknown = [c for c in (classes or []) if c not in DETECTORS]
    notes: List[str] = []
    if unknown:
        notes.append("unknown classes ignored: %s" % ",".join(unknown))
    selected_classes.sort(key=lambda c: CLASS_COST.get(c, 9))

    selected_kinds = _split(kinds)
    if not selected_kinds or "cookie" in selected_kinds:
        # One plain request so the server can seed cookies (Set-Cookie) before
        # we enumerate: the jar then mirrors what the client really holds.
        try:
            sess.get(url, timeout=min(timeout, 5.0))
        except Exception as exc:  # pragma: no cover - target may be down
            notes.append("cookie warm-up failed: %s" % str(exc)[:80])

    candidate_points = (
        list(points)
        if points
        else enumerate_points(
            url,
            session=sess,
            kinds=selected_kinds,
            header_names=header_names or DEFAULT_HEADER_NAMES,
            json_template=json_template,
            guess_cookies=guess_cookies,
        )
    )
    dropped = max(0, len(candidate_points) - max_points)
    candidate_points = candidate_points[:max_points]
    if dropped:
        notes.append("%d further injection points not tested (raise --max-points)" % dropped)

    findings: List[dict] = []
    errors: List[dict] = []
    tested = 0

    for point in candidate_points:
        for cls in selected_classes:
            tested += 1
            try:
                with injecting(sess, point, param):
                    raw = _call_detector(cls, url, param, sess, timeout)
            except Exception as exc:
                logger.debug("%s on %s failed: %s", cls, point.label, exc)
                errors.append({"class": cls, "point": point.label, "error": str(exc)[:200]})
                continue
            item = _normalize(cls, point, raw)
            if item["vulnerable"]:
                findings.append(item)
                if len(findings) >= max_findings:
                    notes.append("finding cap reached (%d)" % max_findings)
                    break
        if len(findings) >= max_findings:
            break

    tested_points = sorted({f["point"] for f in findings})
    return {
        "url": url,
        "param": param,
        "matrix": {
            "tested": tested,
            "vulnerable": len(findings),
            "points": [p.label for p in candidate_points],
            "classes": selected_classes,
            "hit_points": tested_points,
        },
        "findings": findings,
        "errors": errors,
        "notes": notes,
    }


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
    kinds=None,
    max_points: int = 40,
    max_findings: int = 50,
    guess_cookies: bool = True,
    all_params: bool = False,
) -> dict:
    """CLI-compatible entry point (comma-separated lists accepted)."""
    kwargs = {
        "classes": _split(classes),
        "kinds": _split(kinds),
        "sess": sess,
        "timeout": timeout,
        "max_points": max_points,
        "max_findings": max_findings,
        "guess_cookies": guess_cookies,
    }
    if not all_params:
        return scan(url, param=param, **kwargs)

    names = list(parse_qs(urlparse(url).query, keep_blank_values=True))
    if not names:
        return scan(url, param=param, **kwargs)

    merged = {
        "url": url,
        "param": ",".join(names),
        "matrix": {"tested": 0, "vulnerable": 0, "points": [], "params": names, "hit_points": []},
        "findings": [],
        "errors": [],
        "notes": [],
    }
    seen: set = set()
    folded = 0
    for name in names:
        result = scan(url, param=name, **kwargs)
        merged["matrix"]["tested"] += result["matrix"].get("tested", 0)
        for point in result["matrix"].get("points", []):
            if point not in merged["matrix"]["points"]:
                merged["matrix"]["points"].append(point)
        for finding in result.get("findings") or []:
            # cookie/header/path carriers do not depend on the parameter name:
            # the server reads the cookie, not the query key.  Two parameters
            # landing on the same carrier are one finding, not two.
            key = (finding.get("point"), finding.get("type"))
            if key in seen:
                folded += 1
                continue
            seen.add(key)
            finding["param"] = name
            merged["findings"].append(finding)
        merged["errors"].extend(result.get("errors") or [])
        for note in result.get("notes") or []:
            if note not in merged["notes"]:
                merged["notes"].append(note)

    if folded:
        merged["notes"].append(
            "%d duplicate hits folded (same carrier reaches the same sink)" % folded
        )
    merged["matrix"]["vulnerable"] = len(merged["findings"])
    merged["matrix"]["hit_points"] = sorted(
        {"%s@%s" % (f["point"], f.get("param")) for f in merged["findings"]}
    )
    return merged


__all__ = ["DETECTORS", "DEFAULT_CLASSES", "check", "scan"]
