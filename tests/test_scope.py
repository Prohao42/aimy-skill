"""Scope allowlist and CLI/MCP enforcement tests (no real network)."""

import ipaddress
from types import SimpleNamespace

import pytest

from tools import scope


def _policy(entries, allow_private=False, resolved=None):
    policy = scope.ScopePolicy(entries, allow_private=allow_private)
    table = resolved or {}
    policy._resolve = lambda host: [ipaddress.ip_address(ip) for ip in table.get(host, [])]
    return policy


def test_disabled_policy_is_noop():
    policy = scope.ScopePolicy([])
    assert policy.enabled is False
    policy.validate("http://anything.example/")
    assert policy.validate_args(SimpleNamespace(url="http://anything.example/")) is None


def test_exact_host_and_case_insensitive():
    policy = _policy(["target.internal"])
    policy.validate("http://TARGET.internal:8080/login")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://other.internal/")


def test_wildcard_matches_subdomain_and_base():
    policy = _policy(["*.corp.example"])
    policy.validate("https://app.corp.example/")
    policy.validate("https://corp.example/")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("https://evilcorp.example/")


def test_port_specific_entry():
    policy = _policy(["10.1.2.3:8080"])
    policy.validate("http://10.1.2.3:8080/x")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://10.1.2.3:9090/x")


def test_cidr_entry_matches_member_host():
    policy = _policy(["10.20.0.0/16"])
    policy.validate("http://10.20.5.6/")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://10.21.0.1/")


def test_scheme_and_path_prefix_entry():
    policy = _policy(["https://app.example/api/"])
    policy.validate("https://app.example/api/users")
    policy.validate("https://app.example/api")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("https://app.example/admin")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://app.example/api/users")


def test_missing_hostname_is_denied():
    policy = _policy(["example.com"])
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http:///nohost")


def test_private_resolution_rejected_by_default():
    policy = _policy(["internal.example"], resolved={"internal.example": ["10.0.0.5"]})
    with pytest.raises(scope.ScopeDeniedError) as exc:
        policy.validate("http://internal.example/")
    assert "private address" in str(exc.value)


def test_private_resolution_allowed_with_explicit_private_entry():
    policy = _policy(
        ["internal.example", "10.0.0.0/24"], resolved={"internal.example": ["10.0.0.5"]}
    )
    policy.validate("http://internal.example/")


def test_private_resolution_allowed_with_allow_private():
    policy = _policy(
        ["internal.example"], allow_private=True, resolved={"internal.example": ["10.0.0.5"]}
    )
    policy.validate("http://internal.example/")


def test_hostname_entry_does_not_whitelist_private_dns_rebinding():
    policy = _policy(["rebind.example"], resolved={"rebind.example": ["127.0.0.1"]})
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://rebind.example/")


def test_from_args_reads_env_and_file(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("# comment\n10.0.0.0/24\n*.corp.example\n", encoding="utf-8")
    monkeypatch.setenv("AIMY_SCOPE", "env.example")
    args = SimpleNamespace(scope="cli.example, 192.168.1.0/24", scope_file=str(scope_file))
    policy = scope.ScopePolicy.from_args(args)
    assert policy is not None
    assert "env.example" in policy.entries
    assert "cli.example" in policy.entries
    assert "192.168.1.0/24" in policy.entries
    assert "10.0.0.0/24" in policy.entries
    assert "*.corp.example" in policy.entries


def test_from_args_disabled_when_empty(monkeypatch):
    monkeypatch.delenv("AIMY_SCOPE", raising=False)
    args = SimpleNamespace(scope="", scope_file="", allow_private=False)
    assert scope.ScopePolicy.from_args(args) is None


def test_apply_requires_scope_when_requested(monkeypatch):
    monkeypatch.delenv("AIMY_SCOPE", raising=False)
    args = SimpleNamespace(
        url="http://target.example/", scope="", scope_file="", allow_private=False
    )
    with pytest.raises(scope.ScopeDeniedError) as exc:
        scope.apply(args, require=True)
    assert "scope is required" in str(exc.value)
    assert scope.current() is None


def test_apply_validates_urls_and_resets_on_failure(monkeypatch):
    monkeypatch.delenv("AIMY_SCOPE", raising=False)
    args = SimpleNamespace(
        url="http://outside.example/", scope="inside.example", scope_file="", allow_private=False
    )
    with pytest.raises(scope.ScopeDeniedError):
        scope.apply(args, require=False)
    assert scope.current() is None


def test_apply_activates_and_reset_restores(monkeypatch):
    monkeypatch.delenv("AIMY_SCOPE", raising=False)
    args = SimpleNamespace(
        url="http://inside.example/", scope="inside.example", scope_file="", allow_private=False
    )
    policy, token = scope.apply(args, require=False)
    try:
        assert scope.current() is policy
        assert policy.enabled
    finally:
        scope.reset(token)
    assert scope.current() is None


def test_enforce_args_keeps_policy_active(monkeypatch):
    monkeypatch.delenv("AIMY_SCOPE", raising=False)
    args = SimpleNamespace(
        url="http://inside.example/", scope="inside.example", scope_file="", allow_private=False
    )
    policy = scope.enforce_args(args, require=False)
    try:
        assert scope.current() is policy
    finally:
        scope.activate(None)


class _FakeSession:
    def __init__(self):
        self.calls = []

    def send(self, request, **kwargs):
        self.calls.append(request.url)
        return "sent"


def test_attach_blocks_out_of_scope_and_allows_in_scope():
    policy = _policy(["10.0.0.0/24"])
    session = _FakeSession()
    scope.attach(session, policy=policy)
    assert session.send(SimpleNamespace(url="http://10.0.0.5/")) == "sent"
    with pytest.raises(scope.ScopeDeniedError):
        session.send(SimpleNamespace(url="http://192.168.1.5/"))
    assert session.calls == ["http://10.0.0.5/"]


def test_attach_replaces_previous_policy_and_detach_restores():
    first = _policy(["10.0.0.0/24"])
    second = _policy(["10.0.1.0/24"])
    session = _FakeSession()
    original_send = session.send
    scope.attach(session, policy=first)
    scope.attach(session, policy=second)
    assert session.send(SimpleNamespace(url="http://10.0.1.5/")) == "sent"
    with pytest.raises(scope.ScopeDeniedError):
        session.send(SimpleNamespace(url="http://10.0.0.5/"))
    scope.detach(session)
    assert session.send.__func__ is original_send.__func__
    assert not hasattr(session, "_aimy_scope_policy")


def test_scope_denied_alias():
    assert scope.ScopeDenied is scope.ScopeDeniedError


def test_from_args_ignores_argparse_suppress(monkeypatch, tmp_path):
    monkeypatch.delenv("AIMY_SCOPE", raising=False)
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("10.0.0.0/8\n", encoding="utf-8")
    args = SimpleNamespace(
        scope="==SUPPRESS==", scope_file=str(scope_file), allow_private="==SUPPRESS=="
    )
    policy = scope.ScopePolicy.from_args(args)
    assert policy.entries == ["10.0.0.0/8"]
    assert policy.allow_private is False


def test_resolve_skips_invalid_addresses_and_caches(monkeypatch):
    calls = []

    def fake_getaddrinfo(host, port):
        calls.append(host)
        return [
            (2, 1, 6, "", ("not-an-ip", 0)),
            (2, 1, 6, "", ("93.184.216.34", 0)),
        ]

    monkeypatch.setattr(scope.socket, "getaddrinfo", fake_getaddrinfo)
    policy = scope.ScopePolicy(["example.com"])
    policy.validate("http://example.com/")
    policy.validate("http://example.com/second")
    assert calls == ["example.com"]


def test_bracket_entries_match_host_and_optional_port():
    policy = scope.ScopePolicy(["[::1]:8080"], allow_private=True)
    policy.validate("http://[::1]:8080/")
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://[::1]:9090/")

    policy = scope.ScopePolicy(["[::1]"], allow_private=True)
    policy.validate("http://[::1]/")


def test_invalid_port_entry_does_not_match():
    policy = _policy(["target.example:notaport"])
    with pytest.raises(scope.ScopeDeniedError):
        policy.validate("http://target.example/")


def test_global_star_and_url_without_path():
    assert _policy(["*"]).validate("http://anything.example/") is None
    assert _policy(["https://app.example"]).validate("https://app.example/deep/path") is None


def test_explicit_private_entries_allowed():
    _policy(["localhost"], resolved={"localhost": ["127.0.0.1"]}).validate("http://localhost/")
    _policy(["http://10.1.2.3"], resolved={"10.1.2.3": ["10.1.2.3"]}).validate("http://10.1.2.3/")
    _policy(["localhost:80"], resolved={"localhost": ["127.0.0.1"]}).validate(
        "http://localhost:80/"
    )
    _policy(["127.0.0.1:80"], resolved={"127.0.0.1": ["127.0.0.1"]}).validate(
        "http://127.0.0.1:80/"
    )


def test_wildcard_does_not_authorize_private_resolution():
    policy = _policy(["*.corp.example"], resolved={"app.corp.example": ["10.0.0.9"]})
    with pytest.raises(scope.ScopeDeniedError) as exc:
        policy.validate("http://app.corp.example/")
    assert "private address" in str(exc.value)


def test_attach_uses_active_policy_when_none_given():
    policy = _policy(["10.0.0.0/24"])
    session = _FakeSession()
    token = scope.activate(policy)
    try:
        scope.attach(session)
        assert session.send(SimpleNamespace(url="http://10.0.0.5/")) == "sent"
        with pytest.raises(scope.ScopeDeniedError):
            session.send(SimpleNamespace(url="http://10.0.1.5/"))
    finally:
        scope.detach(session)
        scope.reset(token)


def test_attach_noop_cases():
    session = _FakeSession()
    original = session.send
    scope.attach(session, policy=scope.ScopePolicy([]))
    assert session.send == original
    assert not hasattr(session, "_aimy_scope_policy")
    assert scope.attach(None, policy=scope.ScopePolicy(["10.0.0.0/24"])) is None
    assert scope.attach(session, policy=None) is session

    policy = _policy(["10.0.0.0/24"])
    scope.attach(session, policy=policy)
    wrapped = session.send
    scope.attach(session, policy=policy)
    assert session.send == wrapped
    scope.detach(session)


def test_detach_none_and_readonly_attributes():
    assert scope.detach(None) is None

    class _Trap:
        @property
        def _aimy_scope_policy(self):
            return "x"

        @property
        def _aimy_scope_original_send(self):
            return None

    trap = _Trap()
    assert scope.detach(trap) is trap
