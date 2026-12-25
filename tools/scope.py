"""Target authorization scope and session-level URL enforcement.

A scope is an allowlist.  When configured, every request sent through a
managed session (including redirects) must match an entry.  Public hostnames
that resolve to private/link-local addresses are rejected unless the scope
explicitly authorizes that private target or ``--allow-private`` is set.
"""

from __future__ import annotations

import contextvars
import ipaddress
import os
import socket
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse

URL_ARG_NAMES = ("url", "target", "auth_url", "api_url", "base_url", "login_url")

_ACTIVE_POLICY: contextvars.ContextVar = contextvars.ContextVar("aimy_scope_policy", default=None)


class ScopeDeniedError(RuntimeError):
    """A requested target is outside the authorized scope."""

    def __init__(self, url: str, reason: str):
        super().__init__("scope denied for %s: %s" % (url, reason))
        self.url = url
        self.reason = reason


# Backwards-compatible alias for callers that imported the original name.
ScopeDenied = ScopeDeniedError


def _split_entries(value: str) -> List[str]:
    entries = []
    for line in (value or "").splitlines():
        line = line.split("#", 1)[0]
        for item in line.replace(";", ",").split(","):
            item = item.strip()
            if item:
                entries.append(item)
    return entries


class ScopePolicy:
    """Immutable-ish allowlist policy used by CLI, MCP and managed sessions."""

    def __init__(self, entries: Iterable[str], allow_private: bool = False):
        self.entries = list(dict.fromkeys(entries))
        self.allow_private = bool(allow_private)
        self._dns_cache: Dict[str, List[Any]] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.entries)

    @classmethod
    def from_args(cls, args=None) -> Optional["ScopePolicy"]:
        entries: List[str] = []
        entries.extend(_split_entries(os.environ.get("AIMY_SCOPE", "")))
        if args is not None:
            scope_value = getattr(args, "scope", "") or ""
            if str(scope_value) == "==SUPPRESS==":
                scope_value = ""
            entries.extend(_split_entries(scope_value))
            scope_file = getattr(args, "scope_file", "") or ""
            if scope_file and str(scope_file) != "==SUPPRESS==":
                with open(scope_file, encoding="utf-8") as handle:
                    entries.extend(_split_entries(handle.read()))
        if not entries:
            return None
        allow_private = getattr(args, "allow_private", False)
        if allow_private == "==SUPPRESS==":
            allow_private = False
        return cls(entries, allow_private=bool(allow_private))

    def _resolve(self, host: str) -> List[Any]:
        cached = self._dns_cache.get(host)
        if cached is not None:
            return cached
        addresses = []
        try:
            for info in socket.getaddrinfo(host, None):
                address = info[4][0]
                try:
                    addresses.append(ipaddress.ip_address(address))
                except ValueError:
                    continue
        except (socket.gaierror, OSError):
            pass
        unique = list(dict.fromkeys(addresses))
        self._dns_cache[host] = unique
        return unique

    @staticmethod
    def _host_matches(host: str, port: Optional[int], entry: str) -> bool:
        entry = entry.strip().lower().rstrip("/")
        if entry.startswith("[") and "]" in entry:
            host_part, _, port_part = entry[1:].partition("]")
            expected_port = int(port_part[1:]) if port_part.startswith(":") else None
            return host == host_part and (expected_port is None or expected_port == port)
        if entry.startswith("*."):
            base = entry[2:]
            return host == base or host.endswith("." + base)
        if ":" in entry and entry.count(":") == 1:
            host_part, port_part = entry.rsplit(":", 1)
            try:
                return host == host_part and port == int(port_part)
            except ValueError:
                return False
        return host == entry

    def _entry_matches(self, parsed, host: str, addresses, entry: str) -> bool:
        entry = entry.strip()
        if entry == "*":
            return True
        if "://" in entry:
            expected = urlparse(entry)
            actual_origin = "%s://%s" % (parsed.scheme, parsed.netloc)
            expected_origin = "%s://%s" % (expected.scheme, expected.netloc)
            if actual_origin.lower() != expected_origin.lower():
                return False
            expected_path = expected.path.rstrip("/")
            if not expected_path:
                return True
            return parsed.path.rstrip("/").startswith(expected_path)
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return self._host_matches(host, parsed.port, entry.lower())
        candidates = addresses or []
        try:
            candidates = list(candidates) + [ipaddress.ip_address(host)]
        except ValueError:
            pass
        return any(address in network for address in candidates)

    @staticmethod
    def _is_private(address) -> bool:
        return bool(
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        )

    def validate(self, value: str) -> None:
        """Raise ScopeDenied when ``value`` is outside the allowlist."""
        if not self.enabled or not value:
            return
        candidate = value if "://" in value else "//" + value
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise ScopeDeniedError(value, "target has no hostname")

        addresses = self._resolve(host)
        matched = [
            entry for entry in self.entries if self._entry_matches(parsed, host, addresses, entry)
        ]
        if not matched:
            raise ScopeDeniedError(value, "host is not in scope %s" % ", ".join(self.entries))

        private = [address for address in addresses if self._is_private(address)]
        if private and not self.allow_private:
            explicitly_private = any(
                self._entry_is_private(entry, host, addresses) for entry in matched
            )
            if not explicitly_private:
                raise ScopeDeniedError(
                    value,
                    "host resolves to private address %s (use --allow-private or an explicit private scope entry)"
                    % ", ".join(str(address) for address in private),
                )

    def _entry_is_private(self, entry: str, host: str, addresses) -> bool:
        entry = entry.strip().lower().rstrip("/")
        if entry in ("localhost", "localhost.localdomain"):
            return True
        if "://" in entry:
            entry = urlparse(entry).hostname or ""
        if entry.startswith("*."):
            return False
        host_part = entry.split(":", 1)[0].strip("[]")
        try:
            return ipaddress.ip_network(entry, strict=False).is_private
        except ValueError:
            pass
        if host_part in ("localhost", "localhost.localdomain"):
            return True
        try:
            if ipaddress.ip_address(host_part).is_private:
                return True
        except ValueError:
            pass
        # 主机名即使解析到私网也不视为显式授权，防止 DNS rebinding。
        return False

    def validate_args(self, args) -> None:
        for name in URL_ARG_NAMES:
            value = getattr(args, name, "") or ""
            if isinstance(value, str):
                self.validate(value)


def activate(policy: Optional[ScopePolicy]):
    return _ACTIVE_POLICY.set(policy)


def reset(token) -> None:
    """Restore the previous active policy (pair with ``activate``)."""
    _ACTIVE_POLICY.reset(token)


def current() -> Optional[ScopePolicy]:
    return _ACTIVE_POLICY.get()


def attach(session, policy: Optional[ScopePolicy] = None):
    """Attach a scope policy to a requests.Session (redirects included)."""
    if policy is None:
        policy = current()
    if policy is None or not policy.enabled or session is None:
        return session
    if getattr(session, "_aimy_scope_policy", None) is policy:
        return session
    base_send = getattr(session, "_aimy_scope_original_send", None) or session.send

    def scoped_send(request, **kwargs):
        policy.validate(request.url)
        return base_send(request, **kwargs)

    session.send = scoped_send
    session._aimy_scope_policy = policy
    session._aimy_scope_original_send = base_send
    return session


def detach(session):
    """Remove any scope wrapper previously installed on the session."""
    if session is None:
        return session
    base_send = getattr(session, "_aimy_scope_original_send", None)
    if base_send is not None:
        session.send = base_send
    for attr in ("_aimy_scope_policy", "_aimy_scope_original_send"):
        if hasattr(session, attr):
            try:
                delattr(session, attr)
            except AttributeError:
                pass
    return session


def apply(args, require: bool = False):
    """Build + activate a policy for a parsed args namespace.

    Returns ``(policy, token)``; pass the token to :func:`reset` when done.
    On validation failure the previous policy is restored before raising.
    """
    policy = ScopePolicy.from_args(args)
    token = _ACTIVE_POLICY.set(policy)
    try:
        url_values = [
            getattr(args, name, "") or ""
            for name in URL_ARG_NAMES
            if isinstance(getattr(args, name, "") or "", str)
        ]
        url_values = [value for value in url_values if value]
        if require and url_values and (policy is None or not policy.enabled):
            raise ScopeDeniedError(
                url_values[0],
                "scope is required; pass --scope, --scope-file or AIMY_SCOPE",
            )
        if policy is not None:
            policy.validate_args(args)
    except Exception:
        _ACTIVE_POLICY.reset(token)
        raise
    return policy, token


def enforce_args(args, require: bool = False) -> Optional[ScopePolicy]:
    """Build and activate the policy, then validate URL-like CLI arguments."""
    policy, _token = apply(args, require=require)
    return policy


__all__ = [
    "ScopeDenied",
    "ScopeDeniedError",
    "ScopePolicy",
    "activate",
    "apply",
    "attach",
    "current",
    "detach",
    "enforce_args",
    "reset",
]
