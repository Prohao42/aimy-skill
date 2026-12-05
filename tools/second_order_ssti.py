"""Second-order (stored) SSTI detection.

Same shape as :mod:`tools.second_order_xss`, different oracle.  A value is
stored through a normal form/API and later rendered by a template engine --
mail templates, report headers, nicknames in an admin console, PDF generators.
The reflection is invisible at write time and often on a different endpoint.

Detection is arithmetic, not string matching:

1. **Store/fetch proof** -- write a plain marker, read it back.  No marker, no
   verdict; a broken store/fetch pair must never look like a finding.
2. **Unique product** -- write ``{{A*B}}`` with random four-digit operands and
   look for the exact product.  The product is chosen at runtime so a page that
   already contains "49" cannot produce a false positive.

An engine that echoes ``{{73658*917}}`` verbatim is recorded as evidence of no
evaluation; an engine that returns ``67544086`` is a template injection.
"""

from __future__ import annotations

import random
import re
from typing import Any, Dict, List, Optional, Tuple

import requests

from tools._session import make_session
from tools.log_utils import get_logger

logger = get_logger("second_order_ssti")

MARKER = "sos7k"

# (engine, payload template with two integer slots).  Covers the engines that
# show up in Java/PHP/Python/Node/Ruby stacks; ERB/Razor use the same shape.
ENGINES: List[Tuple[str, str]] = [
    ("jinja2/twig", "{{%d*%d}}"),
    ("freemarker", "${%d*%d}"),
    ("thymeleaf", "[[${%d*%d}]]"),
    ("erb/ejs", "<%%= %d*%d %%>"),
    ("velocity", "#set($aimy=%d*%d)$aimy"),
    ("smarty", "{%d*%d}"),
]

STORE_PATHS = ("/profile", "/settings", "/api/user", "/comment", "/feedback", "/template")
FETCH_PATHS = ("/profile", "/me", "/account", "/api/user", "/comment", "/feedback", "/preview")

_ARITH_RE = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")


def _guess_endpoints(url: str) -> Dict[str, Any]:
    parsed = requests.utils.urlparse(url)
    base = "%s://%s" % (parsed.scheme, parsed.netloc)
    path = parsed.path.rstrip("/")
    return {
        "store": url,
        "fetch": url,
        "fallback_store": [base + p for p in STORE_PATHS] + ([base + path] if path else []),
        "fallback_fetch": [base + p for p in FETCH_PATHS] + ([base + path] if path else []),
    }


def _store(sess, url, param, value, timeout, as_json=False):
    if as_json:
        return sess.post(url, json={param: value}, timeout=timeout)
    return sess.post(url, data={param: value}, timeout=timeout)


def _render_delta(before: str, after: str) -> str:
    if before and after.startswith(before):
        return after[len(before) :]
    return after


def _operands(seed: Optional[int] = None) -> Tuple[int, int]:
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    # Four digits each: the product is 8 digits, which no incidental page text
    # is going to contain by accident.
    return rng.randint(1000, 9999), rng.randint(1000, 9999)


def check(
    url: str,
    param: str = "name",
    sess: Optional[requests.Session] = None,
    timeout: float = 10.0,
    store_url: Optional[str] = None,
    fetch_url: Optional[str] = None,
    as_json: bool = False,
    seed: Optional[int] = None,
) -> dict:
    """Store template payloads, re-fetch, and report only evaluated arithmetic."""
    sess = sess or make_session()
    endpoints = _guess_endpoints(url)
    store_url = store_url or endpoints["store"]
    fetch_url = fetch_url or endpoints["fetch"]

    result: dict = {
        "vulnerable": False,
        "type": "stored_ssti",
        "engine": None,
        "evidence": [],
        "store_url": store_url,
        "fetch_url": fetch_url,
        "payload": None,
        "storage_confirmed": False,
        "confidence": "low",
        "confidence_score": 0.0,
    }

    try:
        baseline = sess.get(fetch_url, timeout=timeout).text
    except Exception as exc:
        logger.debug("stored ssti baseline fetch failed: %s", exc)
        result["evidence"].append("fetch_failed")
        return result
    if not baseline:
        result["evidence"].append("fetch_failed")
        return result

    proof_marker = "%s_proof" % MARKER
    try:
        _store(sess, store_url, param, proof_marker, timeout, as_json)
        after = sess.get(fetch_url, timeout=timeout).text
    except Exception as exc:
        logger.debug("stored ssti store/fetch failed: %s", exc)
        result["evidence"].append("store_failed")
        return result

    if proof_marker not in after:
        for candidate_store in endpoints["fallback_store"][:3]:
            for candidate_fetch in endpoints["fallback_fetch"][:3]:
                try:
                    _store(sess, candidate_store, param, proof_marker, timeout, as_json)
                    probe = sess.get(candidate_fetch, timeout=timeout).text
                except Exception:
                    continue
                if proof_marker in probe:
                    store_url, fetch_url, after = candidate_store, candidate_fetch, probe
                    result["store_url"], result["fetch_url"] = store_url, fetch_url
                    break
            if proof_marker in after:
                break
        else:
            result["evidence"].append("storage_not_confirmed")
            return result

    result["storage_confirmed"] = True
    before = after.replace(proof_marker, "")
    a, b = _operands(seed)
    product = str(a * b)

    for engine, template in ENGINES:
        payload = template % (a, b)
        tagged = "%s_%s" % (MARKER, payload)
        try:
            _store(sess, store_url, param, tagged, timeout, as_json)
            rendered = sess.get(fetch_url, timeout=timeout).text
        except Exception as exc:
            logger.debug("stored ssti %s failed: %s", engine, exc)
            continue

        delta = _render_delta(before, rendered)
        if product in delta and payload not in delta:
            result["vulnerable"] = True
            result["engine"] = engine
            result["payload"] = payload
            result["confidence"] = "high"
            result["confidence_score"] = 0.95
            result["evidence"].append("%s evaluated %dx%d -> %s" % (engine, a, b, product))
            result["evidence"].append("store=%s fetch=%s" % (store_url, fetch_url))
            return result
        if payload in delta:
            result["evidence"].append("%s echoed literally (not evaluated)" % engine)

    if not result["vulnerable"]:
        result["evidence"].append("storage confirmed, no engine evaluated the payload")
    return result


def check_simple(url: str, param: str = "name", sess=None, timeout: float = 10.0) -> dict:
    """Signature-compatible wrapper for the data-driven dispatcher."""
    return check(url, param=param, sess=sess, timeout=timeout)


__all__ = ["ENGINES", "MARKER", "_ARITH_RE", "check", "check_simple"]
