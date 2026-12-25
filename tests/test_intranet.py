"""Offline tests for the intranet recon engine."""

import sys

import pytest

import main
from tools import intranet


class _FakeSocket:
    def __init__(self, results, log):
        self._results = results
        self._log = log
        self._port = None

    def settimeout(self, timeout):
        pass

    def connect_ex(self, address):
        host, port = address
        self._log.append((host, port))
        return 0 if self._results.get(port) else 111

    def close(self):
        pass


class _Resp:
    def __init__(self, status_code=200, text="", headers=None, url="http://x/"):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url


def test_expand_ports_presets_and_custom_ranges():
    assert intranet.expand_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert intranet.expand_ports("80,80,22") == [22, 80]
    assert 445 in intranet.expand_ports(preset="common")
    assert intranet.expand_ports(preset="web") == sorted(intranet.PORT_PRESETS["web"])
    with pytest.raises(ValueError):
        intranet.expand_ports(preset="nope")
    for bad in ("0", "70000", "abc", "80-70", "1-70000"):
        with pytest.raises(ValueError):
            intranet.expand_ports(bad)


def test_validate_target_specs_accepts_and_rejects():
    tokens = intranet.validate_target_specs(
        ["192.168.1.1", "10.0.0.0/30", "192.168.2.10-12", "app.corp.local"], max_hosts=100
    )
    assert tokens == ["192.168.1.1", "10.0.0.0/30", "192.168.2.10-12", "app.corp.local"]
    with pytest.raises(ValueError):
        intranet.validate_target_specs(["192.168.1.300"])
    with pytest.raises(ValueError):
        intranet.validate_target_specs(["10.0.0.0/33"])
    with pytest.raises(ValueError):
        intranet.validate_target_specs(["bad$host"])
    with pytest.raises(ValueError):
        intranet.validate_target_specs(["10.0.0.0/24"], max_hosts=100)


def test_parse_targets_expands_cidr_range_and_dedupes():
    parsed = intranet.parse_targets(
        ["192.168.1.0/30", "192.168.1.10-12", "192.168.1.11"]  # overlap dedupes
    )
    assert parsed["hosts"] == [
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
    ]
    assert parsed["explicit"] == ["192.168.1.11"]
    assert parsed["networks"] == ["192.168.1.0/30"]

    full = intranet.parse_targets(["192.168.2.10-192.168.2.12"])
    assert full["hosts"] == ["192.168.2.10", "192.168.2.11", "192.168.2.12"]
    assert full["explicit"] == []


def test_parse_targets_range_and_limits():
    with pytest.raises(ValueError):
        intranet.parse_targets(["192.168.1.20-10"])
    with pytest.raises(ValueError):
        intranet.parse_targets(["10.0.0.0/16"], max_hosts=50)
    with pytest.raises(ValueError):
        intranet.parse_targets(["999.1.1.1"])
    with pytest.raises(ValueError):
        intranet.parse_targets(["not a host$"])


def test_parse_targets_resolves_hostname(monkeypatch):
    def fake_getaddrinfo(token, port, family=0, type=0):
        assert token == "app.corp.local"
        return [
            (2, 1, 6, "", ("10.0.0.7", 0)),
            (2, 1, 6, "", ("10.0.0.7", 0)),
            (2, 1, 6, "", ("10.0.0.8", 0)),
        ]

    monkeypatch.setattr(intranet.socket, "getaddrinfo", fake_getaddrinfo)
    parsed = intranet.parse_targets(["app.corp.local"])
    assert parsed["hosts"] == ["10.0.0.7", "10.0.0.8"]
    assert parsed["explicit"] == ["10.0.0.7", "10.0.0.8"]


def test_parse_targets_unresolved_hostname_raises(monkeypatch):
    def fake_getaddrinfo(token, port, family=0, type=0):
        raise intranet.socket.gaierror("nope")

    monkeypatch.setattr(intranet.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError):
        intranet.parse_targets(["missing.corp.local"])


def test_icmp_alive(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(
        intranet, "subprocess", SimpleNamespace(run=lambda *a, **k: SimpleNamespace(returncode=0))
    )
    assert intranet.icmp_alive("10.0.0.1", 0.2) is True

    def fail(*args, **kwargs):
        raise OSError("ping missing")

    monkeypatch.setattr(intranet, "subprocess", SimpleNamespace(run=fail))
    assert intranet.icmp_alive("10.0.0.1", 0.2) is False


def test_tcp_probe_alive_returns_first_open_port(monkeypatch):
    log = []
    fake = _FakeSocket({80: True, 443: True}, log)
    monkeypatch.setattr(intranet.socket, "socket", lambda *a, **k: fake)
    assert intranet.tcp_probe_alive("10.0.0.5", ports=(445, 80, 443), timeout=0.1) == 80
    assert [port for _, port in log] == [445, 80]


def test_discover_hosts_combines_arp_icmp_tcp(monkeypatch):
    monkeypatch.setattr(
        intranet,
        "arp_scan",
        lambda: [
            {"ip": "10.0.0.2", "mac": "aa-bb-cc-dd-ee-ff"},
            {"ip": "192.168.99.9", "mac": "ff:ee:dd:cc:bb:aa"},
        ],
    )
    monkeypatch.setattr(intranet, "icmp_alive", lambda host, timeout=1.0: host == "10.0.0.1")
    monkeypatch.setattr(
        intranet,
        "tcp_probe_alive",
        lambda host, ports=None, timeout=0.5: 445 if host == "10.0.0.3" else None,
    )
    hosts = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    alive = intranet.discover_hosts(hosts, threads=4, timeout=0.1)
    by_host = {entry["host"]: entry for entry in alive}
    assert list(by_host) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert by_host["10.0.0.1"]["methods"] == ["icmp"]
    assert by_host["10.0.0.2"]["methods"] == ["arp"]
    assert by_host["10.0.0.2"]["mac"] == "aa-bb-cc-dd-ee-ff"
    assert "tcp:445" in by_host["10.0.0.3"]["methods"]


def test_scan_ports_isolates_failures(monkeypatch):
    monkeypatch.setattr(
        intranet,
        "tcp_open",
        lambda host, port, timeout=1.0: host == "10.0.0.1" and port in (80, 443),
    )
    result = intranet.scan_ports(["10.0.0.1", "10.0.0.2"], [443, 80, 22], timeout=0.1, threads=4)
    assert result == {"10.0.0.1": [80, 443], "10.0.0.2": []}
    assert intranet.scan_ports([], [80]) == {}


def test_fingerprint_service_redis_unauth(monkeypatch):
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: b"+PONG\r\n")
    info = intranet.fingerprint_service("10.0.0.5", 6379, timeout=0.2)
    assert info["service"] == "redis"
    assert "unauth_candidate" in info["tags"]
    assert info["risk"] == "high"
    assert any("Redis" in note for note in info["notes"])


def test_fingerprint_service_memcached_unauth(monkeypatch):
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: b"VERSION 1.6.9\r\n")
    info = intranet.fingerprint_service("10.0.0.5", 11211, timeout=0.2)
    assert info["version"] == "1.6.9"
    assert "unauth_candidate" in info["tags"]


def test_fingerprint_service_ssh_and_mysql_banners(monkeypatch):
    monkeypatch.setattr(
        intranet, "_raw_exchange", lambda *a, **k: b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"
    )
    ssh = intranet.fingerprint_service("10.0.0.5", 22, timeout=0.2)
    assert ssh["version"] == "OpenSSH_9.6p1"
    assert "SSH-2.0" in ssh["banner"]

    handshake = b"\x4a\x00\x00\x00\x0a8.0.32\x00" + b"\x00" * 20
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: handshake)
    mysql = intranet.fingerprint_service("10.0.0.5", 3306, timeout=0.2)
    assert mysql["version"] == "8.0.32"
    assert mysql["banner"] == "MySQL 8.0.32"


def test_fingerprint_service_http_and_docker_es_unauth(monkeypatch):
    http_resp = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\n\r\n<html><title>Portal</title></html>"
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: http_resp)
    web = intranet.fingerprint_service("10.0.0.5", 80, timeout=0.2)
    assert web["protocol"] == "http"
    assert web["server"] == "nginx/1.24"
    assert web["title"] == "Portal"
    assert web["banner"] == "HTTP 200"

    docker_body = '{"ApiVersion":"1.41","Version":"24.0.7"}'
    docker_resp = ("HTTP/1.0 200 OK\r\nServer: Docker\r\n\r\n" + docker_body).encode()
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: docker_resp)
    docker = intranet.fingerprint_service("10.0.0.5", 2375, timeout=0.2)
    assert "unauth_candidate" in docker["tags"]
    assert docker["version"] == "24.0.7"

    es_body = '{"cluster_name":"prod","version":{"number":"8.11.1"}}'
    es_resp = ("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + es_body).encode()
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: es_resp)
    es = intranet.fingerprint_service("10.0.0.5", 9200, timeout=0.2)
    assert "unauth_candidate" in es["tags"]
    assert es["version"] == "8.11.1"


def test_fingerprint_service_unknown_port_detects_http(monkeypatch):
    web_resp = b"HTTP/1.0 200 OK\r\nServer: Custom\r\n\r\n<title>Hidden</title>"
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: web_resp)
    info = intranet.fingerprint_service("10.0.0.5", 18081, timeout=0.2)
    assert info["protocol"] == "http"
    assert info["server"] == "Custom"
    assert info["title"] == "Hidden"


def test_fingerprint_service_unknown_port_tls_http_and_plain_banner(monkeypatch):
    calls = []

    def fake_exchange(host, port, payload=b"", timeout=1.0, tls=False, recv_size=4096):
        calls.append(tls)
        if tls:
            return b"HTTP/1.1 200 OK\r\nServer: TLSApp\r\n\r\n"
        return b""

    monkeypatch.setattr(intranet, "_raw_exchange", fake_exchange)
    info = intranet.fingerprint_service("10.0.0.5", 18082, timeout=0.2)
    assert info["protocol"] == "https"
    assert info["tls"] is True
    assert calls == [False, True]


def test_fingerprint_service_plain_banner(monkeypatch):
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: b"Welcome to banner service\r\n")
    info = intranet.fingerprint_service("10.0.0.5", 9999, timeout=0.2)
    assert info["protocol"] == "tcp"
    assert info["banner"] == "Welcome to banner service"


def test_fingerprint_services_without_banner_uses_stubs():
    result = intranet.fingerprint_services(["10.0.0.1"], {"10.0.0.1": [6379, 80]}, banner=False)
    assert [svc["port"] for svc in result["10.0.0.1"]] == [6379, 80]
    assert result["10.0.0.1"][0]["risk"] == "high"
    assert result["10.0.0.1"][0]["banner"] == ""


def test_probe_web_extracts_title_server_and_login():
    body = (
        "<html><head><title> Corp Login </title></head><body>"
        "<form><input type='password' name='p'></form></body></html>"
    )
    seen = []
    resp = _Resp(
        200, body, {"Server": "nginx", "X-Powered-By": "PHP/8.2"}, "http://10.0.0.5:8080/login"
    )

    def getter(url, timeout):
        seen.append(url)
        return resp

    result = intranet.probe_web("10.0.0.5", 8080, timeout=1.0, getter=getter)
    assert result["url"] == "http://10.0.0.5:8080/"
    assert result["status"] == 200
    assert result["server"] == "nginx"
    assert result["powered_by"] == "PHP/8.2"
    assert result["title"] == "Corp Login"
    assert result["has_login"] is True
    assert result["https"] is False
    assert seen == ["http://10.0.0.5:8080/"]


def test_probe_web_falls_back_to_https():
    def getter(url, timeout):
        if url.startswith("http://"):
            return None
        return _Resp(200, "<html><title>Ok</title></html>", {"server": "tls"}, url)

    result = intranet.probe_web("10.0.0.5", 80, timeout=1.0, getter=getter)
    assert result is not None
    assert result["https"] is True
    assert result["url"] == "https://10.0.0.5:80/"
    assert result["server"] == "tls"


def test_probe_web_returns_none_when_all_fail():
    assert intranet.probe_web("10.0.0.5", 80, timeout=0.1, getter=lambda url, t: None) is None
    assert (
        intranet.probe_web(
            "10.0.0.5", 80, timeout=0.1, getter=lambda url, t: (_ for _ in ()).throw(OSError("x"))
        )
        is None
    )


def test_probe_web_hosts_selects_web_and_detected_http_ports(monkeypatch):
    calls = []

    def fake_probe(host, port, timeout=3.0, getter=None, path="/"):
        calls.append((host, port))
        return {"url": "http://%s:%d/" % (host, port)}

    monkeypatch.setattr(intranet, "probe_web", fake_probe)
    open_map = {"10.0.0.1": [22, 80, 18081]}
    services = {
        "10.0.0.1": [
            {"port": 22, "protocol": "tcp"},
            {"port": 80, "protocol": "http"},
            {"port": 18081, "protocol": "http"},
        ]
    }
    result = intranet.probe_web_hosts(
        ["10.0.0.1"], open_map, services_map=services, timeout=0.5, getter=lambda u, t: None
    )
    assert calls == [("10.0.0.1", 80), ("10.0.0.1", 18081)]
    assert [item["url"] for item in result["10.0.0.1"]] == [
        "http://10.0.0.1:18081/",
        "http://10.0.0.1:80/",
    ]


def _fake_services(hosts, open_map, timeout=1.0, threads=100, banner=True):
    out = {}
    for host in hosts:
        entries = []
        for port in open_map.get(host, []):
            entries.append(
                {
                    "port": port,
                    "service": "redis" if port == 6379 else "http",
                    "protocol": "http",
                    "tls": False,
                    "banner": "HTTP 200",
                    "version": "",
                    "server": "test",
                    "title": "",
                    "tags": ["unauth_candidate"] if port == 6379 else [],
                    "risk": "high" if port == 6379 else "low",
                    "notes": ["Redis 未授权"] if port == 6379 else [],
                }
            )
        out[host] = entries
    return out


def test_run_full_workflow_with_mocks(monkeypatch):
    monkeypatch.setattr(intranet, "get_local_networks", lambda: ["10.9.0.0/30"])
    monkeypatch.setattr(
        intranet, "arp_scan", lambda: [{"ip": "10.9.0.2", "mac": "aa-bb-cc-dd-ee-ff"}]
    )
    monkeypatch.setattr(intranet, "icmp_alive", lambda host, timeout=1.0: host == "10.9.0.1")
    monkeypatch.setattr(intranet, "tcp_probe_alive", lambda host, ports=None, timeout=0.5: None)

    scanned = {}

    def fake_scan(hosts, ports, timeout=1.0, threads=200):
        scanned["hosts"] = list(hosts)
        scanned["ports"] = list(ports)
        return {host: ([80, 6379] if host == "10.9.0.1" else []) for host in hosts}

    monkeypatch.setattr(intranet, "scan_ports", fake_scan)
    monkeypatch.setattr(intranet, "fingerprint_services", _fake_services)
    monkeypatch.setattr(
        intranet,
        "probe_web_hosts",
        lambda hosts, open_map, **kwargs: {
            "10.9.0.1": [
                {
                    "url": "http://10.9.0.1:80/",
                    "final_url": "http://10.9.0.1:80/",
                    "status": 200,
                    "server": "test",
                    "powered_by": "",
                    "title": "Portal",
                    "has_login": True,
                    "https": False,
                }
            ],
            "10.9.0.2": [],
        },
    )

    report = intranet.run(targets=[], ports="22,80,6379", threads=8, connect_timeout=0.2)
    assert report["targets"]["input"] == ["10.9.0.0/30"]
    assert report["targets"]["hosts_total"] == 2
    assert scanned["hosts"] == ["10.9.0.1", "10.9.0.2"]
    assert scanned["ports"] == [22, 80, 6379]
    hosts = {entry["host"]: entry for entry in report["hosts"]}
    assert set(hosts) == {"10.9.0.1", "10.9.0.2"}
    assert hosts["10.9.0.1"]["methods"] == ["icmp"]
    assert hosts["10.9.0.2"]["methods"] == ["arp"]
    assert hosts["10.9.0.2"]["mac"] == "aa-bb-cc-dd-ee-ff"
    assert hosts["10.9.0.1"]["risk"] == "high"
    assert hosts["10.9.0.1"]["high_risk_ports"] == [6379]
    assert hosts["10.9.0.2"]["risk"] == "none"
    assert hosts["10.9.0.1"]["web"][0]["title"] == "Portal"
    summary = report["summary"]
    assert summary["alive_hosts"] == 2
    assert summary["hosts_with_open_ports"] == 1
    assert summary["open_ports"] == 2
    assert summary["risk_counts"]["high"] == 1
    assert summary["high_risk_hosts"] == ["10.9.0.1"]
    assert summary["unauth_candidates"] == [
        {"host": "10.9.0.1", "port": 6379, "service": "redis", "evidence": "Redis 未授权"}
    ]
    assert "10.9.0.0/30" in report["scope"]["entries"]
    assert report["scope"]["allow_private"] is True
    from tools import scope as scope_mod

    assert scope_mod.current() is None


def test_run_scans_explicit_host_without_discovery_reply(monkeypatch):
    monkeypatch.setattr(intranet, "arp_scan", lambda: [])
    monkeypatch.setattr(intranet, "icmp_alive", lambda host, timeout=1.0: False)
    monkeypatch.setattr(intranet, "tcp_probe_alive", lambda host, ports=None, timeout=0.5: None)
    seen = {}

    def fake_scan(hosts, ports, timeout=1.0, threads=200):
        seen["hosts"] = list(hosts)
        return {host: [] for host in hosts}

    monkeypatch.setattr(intranet, "scan_ports", fake_scan)
    monkeypatch.setattr(
        intranet, "fingerprint_services", lambda hosts, open_map, **k: {h: [] for h in hosts}
    )
    monkeypatch.setattr(
        intranet, "probe_web_hosts", lambda hosts, open_map, **k: {h: [] for h in hosts}
    )
    report = intranet.run(targets=["10.7.0.9"], ports="80", threads=2, connect_timeout=0.1)
    assert seen["hosts"] == ["10.7.0.9"]
    entry = report["hosts"][0]
    assert entry["methods"] == ["explicit"]
    assert entry["open_ports"] == []
    assert report["summary"]["alive_hosts"] == 1


def test_run_discovery_disabled_scans_all_and_skips_probes(monkeypatch):
    monkeypatch.setattr(intranet, "get_local_networks", lambda: ["10.8.0.0/30"])

    def forbidden(*args, **kwargs):
        raise AssertionError("should not be called when discovery=False")

    monkeypatch.setattr(intranet, "arp_scan", forbidden)
    monkeypatch.setattr(intranet, "icmp_alive", forbidden)
    seen = {}

    def fake_scan(hosts, ports, timeout=1.0, threads=200):
        seen["hosts"] = list(hosts)
        return {host: [] for host in hosts}

    monkeypatch.setattr(intranet, "scan_ports", fake_scan)
    monkeypatch.setattr(
        intranet, "fingerprint_services", lambda hosts, open_map, **k: {h: [] for h in hosts}
    )
    report = intranet.run(
        targets=[], ports="80", discovery=False, banner=False, web=False, threads=2
    )
    assert seen["hosts"] == ["10.8.0.1", "10.8.0.2"]
    assert all(entry["methods"] == ["assume-alive"] for entry in report["hosts"])
    assert report["discovery"]["enabled"] is False


def _run_main(argv, capsys):
    old = sys.argv
    sys.argv = ["main.py"] + argv
    try:
        try:
            main.main()
            code = 0
        except SystemExit as exc:
            code = exc.code
    finally:
        sys.argv = old
    out = capsys.readouterr().out
    return code, out


def test_cli_intranet_rejects_invalid_target(capsys):
    import json

    code, out = _run_main(["--json", "intranet", "999.1.1.1"], capsys)
    assert code == 2
    payload = json.loads(out)
    assert payload["code"] == "invalid_args"
    assert payload["_meta"]["tool"] == "intranet"


def test_cli_intranet_rejects_bad_port(capsys):
    import json

    code, out = _run_main(["--json", "intranet", "127.0.0.1", "--ports", "99999"], capsys)
    assert code == 2
    assert json.loads(out)["code"] == "invalid_args"


def test_cli_scope_denied_and_allowed(capsys):
    import json

    code, out = _run_main(
        [
            "--json",
            "--scope",
            "example.com",
            "portscan",
            "127.0.0.1",
            "--ports",
            "1",
            "--timeout",
            "0.1",
        ],
        capsys,
    )
    assert code == 4
    payload = json.loads(out)
    assert payload["code"] == "scope_denied"
    assert payload["_meta"]["tool"] == "portscan"

    code, out = _run_main(
        [
            "--json",
            "--scope",
            "127.0.0.1",
            "portscan",
            "127.0.0.1",
            "--ports",
            "1",
            "--timeout",
            "0.1",
        ],
        capsys,
    )
    assert code == 0
    assert json.loads(out)["_meta"]["status"] == "ok"


def test_cli_intranet_quick_local_run(capsys):
    import json

    code, out = _run_main(
        [
            "--json",
            "intranet",
            "127.0.0.1",
            "--ports",
            "1",
            "--no-discovery",
            "--no-banner",
            "--no-web",
            "--connect-timeout",
            "0.1",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["_meta"]["tool"] == "intranet"
    assert payload["targets"]["hosts_total"] == 1
    assert payload["hosts"][0]["methods"] == ["assume-alive"]


def test_host_sort_key_and_target_token_splitting():
    assert intranet._host_sort_key("zeta") == (1, 0, "zeta")
    assert intranet._split_target_tokens([None, "#comment", " a b,c ", " "]) == ["a", "b", "c"]


def test_parse_targets_error_paths(monkeypatch):
    with pytest.raises(ValueError, match="invalid CIDR"):
        intranet.parse_targets(["10.0.0.0/99"])
    with pytest.raises(ValueError, match="exceeds --max-hosts"):
        intranet.parse_targets(["10.0.0.1-10"], max_hosts=3)
    with pytest.raises(ValueError, match="invalid target"):
        intranet.parse_targets(["bad$host"])
    with pytest.raises(ValueError, match="more than --max-hosts"):
        intranet.parse_targets(["10.0.0.0/30"], max_hosts=1)
    with pytest.raises(ValueError, match="invalid target range"):
        intranet.validate_target_specs(["10.0.0.20-10"])

    monkeypatch.setattr(intranet.socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(ValueError, match="cannot resolve"):
        intranet.parse_targets(["empty.example"])


def test_expand_targets_wrapper_and_port_edge_cases():
    assert intranet.expand_targets(["10.0.0.1"]) == ["10.0.0.1"]
    assert intranet.expand_ports("80,,443,") == [80, 443]
    with pytest.raises(ValueError, match="empty port spec"):
        intranet.expand_ports(",,")


def test_tcp_probe_alive_handles_oserror_and_returns_none(monkeypatch):
    class _RaisingSocket(_FakeSocket):
        def connect_ex(self, address):
            self._log.append(address)
            raise OSError("unreachable")

    log = []
    monkeypatch.setattr(intranet.socket, "socket", lambda *a, **k: _RaisingSocket({}, log))
    assert intranet.tcp_probe_alive("10.0.0.5", ports=(80,), timeout=0.1) is None
    assert log == [("10.0.0.5", 80)]


def test_tcp_open_handles_oserror(monkeypatch):
    class _Sock:
        closed = False

        def settimeout(self, timeout):
            pass

        def connect_ex(self, address):
            raise OSError("refused")

        def close(self):
            self.closed = True

    sock = _Sock()
    monkeypatch.setattr(intranet.socket, "socket", lambda *a, **k: sock)
    assert intranet.tcp_open("10.0.0.1", 80, timeout=0.1) is False
    assert sock.closed


def test_scan_ports_swallows_worker_errors(monkeypatch):
    def boom(host, port, timeout=1.0):
        raise RuntimeError("worker fail")

    monkeypatch.setattr(intranet, "tcp_open", boom)
    assert intranet.scan_ports(["10.0.0.1"], [80], timeout=0.1, threads=1) == {"10.0.0.1": []}


def test_risk_for_port_levels():
    assert intranet.risk_for_port(6379) == "high"
    assert intranet.risk_for_port(21) == "medium"
    assert intranet.risk_for_port(12345) == "low"


def test_raw_exchange_success_send_failure_and_connect_failure(monkeypatch):
    class _Sock:
        def __init__(self, data=b"", fail_send=False, fail_close=False):
            self.data = data
            self.fail_send = fail_send
            self.fail_close = fail_close
            self.sent = []
            self.closed = False

        def settimeout(self, timeout):
            pass

        def sendall(self, payload):
            if self.fail_send:
                raise OSError("send failed")
            self.sent.append(payload)

        def recv(self, size):
            return self.data

        def close(self):
            self.closed = True
            if self.fail_close:
                raise OSError("close failed")

    sock = _Sock(b"pong")
    monkeypatch.setattr(intranet.socket, "create_connection", lambda addr, timeout: sock)
    assert intranet._raw_exchange("10.0.0.1", 80, b"PING", 0.2) == b"pong"
    assert sock.sent == [b"PING"]

    sock2 = _Sock(fail_send=True, fail_close=True)
    monkeypatch.setattr(intranet.socket, "create_connection", lambda addr, timeout: sock2)
    assert intranet._raw_exchange("10.0.0.1", 80, b"PING", 0.2) == b""
    assert sock2.closed

    def refuse(addr, timeout):
        raise OSError("refused")

    monkeypatch.setattr(intranet.socket, "create_connection", refuse)
    assert intranet._raw_exchange("10.0.0.1", 80, timeout=0.1) == b""


def test_raw_exchange_tls(monkeypatch):
    seen = []

    class _Plain:
        def settimeout(self, timeout):
            pass

        def close(self):
            pass

    class _Tls:
        def __init__(self):
            self.sent = []

        def settimeout(self, timeout):
            pass

        def sendall(self, payload):
            self.sent.append(payload)

        def recv(self, size):
            return b"tls-data"

        def close(self):
            pass

    class _Ctx:
        def __init__(self):
            self.check_hostname = True
            self.verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            seen.append(server_hostname)
            return _Tls()

    ctx = _Ctx()
    monkeypatch.setattr(intranet.socket, "create_connection", lambda addr, timeout: _Plain())
    monkeypatch.setattr(intranet.ssl, "create_default_context", lambda: ctx)
    assert intranet._raw_exchange("10.0.0.1", 443, b"GET", timeout=0.2, tls=True) == b"tls-data"
    assert ctx.check_hostname is False
    assert ctx.verify_mode == intranet.ssl.CERT_NONE
    assert seen == ["10.0.0.1"]


def test_json_and_mysql_parser_edge_cases():
    assert intranet._json_dict("{oops") == {}
    assert intranet._json_dict("[1,2]") == {}
    assert intranet._parse_mysql_version(b"short") == ""
    assert intranet._parse_mysql_version(b"\x01\x00\x00\x00\xff" + b"x" * 10) == ""
    assert intranet._parse_mysql_version(b"\x01\x00\x00\x00\x0a" + b"8.0.32xxxx") == ""


def test_fingerprint_banner_hint_and_unknown_tls_banner(monkeypatch):
    monkeypatch.setattr(intranet, "_raw_exchange", lambda *a, **k: b"")
    hinted = intranet.fingerprint_service("10.0.0.5", 22, timeout=0.2, banner_hint="pre-banner")
    assert hinted["banner"] == "pre-banner"

    def fake(h, p, payload=b"", timeout=1.0, tls=False, recv_size=4096):
        return b"TLS-BANNER" if tls else b""

    monkeypatch.setattr(intranet, "_raw_exchange", fake)
    info = intranet.fingerprint_service("10.0.0.5", 9998, timeout=0.2)
    assert info["protocol"] == "tcp"
    assert info["banner"] == "TLS-BANNER"


def test_fingerprint_services_runs_probes_and_swallows_errors(monkeypatch):
    calls = []

    def fake(host, port, timeout):
        calls.append((host, port))
        if port == 81:
            raise RuntimeError("boom")
        return {
            "port": port,
            "service": "http",
            "protocol": "http",
            "tls": False,
            "banner": "HTTP 200",
            "version": "",
            "server": "test",
            "title": "",
            "tags": [],
            "risk": "low",
            "notes": [],
        }

    monkeypatch.setattr(intranet, "fingerprint_service", fake)
    result = intranet.fingerprint_services(
        ["10.0.0.1"], {"10.0.0.1": [81, 80]}, timeout=0.2, threads=2
    )
    assert sorted(calls) == [("10.0.0.1", 80), ("10.0.0.1", 81)]
    assert [svc["port"] for svc in result["10.0.0.1"]] == [80]


def test_fingerprint_services_empty_pairs():
    assert intranet.fingerprint_services(["10.0.0.1"], {"10.0.0.1": []}) == {"10.0.0.1": []}


def test_header_handles_missing_and_broken_headers():
    assert intranet._header({}, "Server") == ""
    assert intranet._header({"server": "nginx"}, "SERVER") == "nginx"

    class _ItemsBoom:
        def items(self):
            raise ValueError("boom")

        def get(self, name, default=None):
            assert name == "Server"
            return "Fallback"

    assert intranet._header(_ItemsBoom(), "Server") == "Fallback"

    class _GetBoom:
        def items(self):
            return []

        def get(self, name, default=None):
            raise ValueError("boom")

    assert intranet._header(_GetBoom(), "Server") == ""


def test_probe_web_uses_default_getter(monkeypatch):
    monkeypatch.setattr(
        intranet,
        "_web_getter",
        lambda: lambda url, timeout: _Resp(200, "<title>X</title>", {}, url),
    )
    result = intranet.probe_web("10.0.0.5", 80, timeout=0.2)
    assert result["title"] == "X"


def test_web_session_reuses_session_and_handles_policy(monkeypatch):
    from tools import scope

    calls = []

    class _FakeWebSession:
        def __init__(self, fail=False):
            self.fail = fail

        def send(self, request, **kwargs):
            return "sent"

        def get(self, url, **kwargs):
            if self.fail:
                raise OSError("network down")
            calls.append((url, kwargs))
            return "resp"

    session = _FakeWebSession()
    monkeypatch.setattr("tools._session.make_session", lambda **kw: session)
    if hasattr(intranet._WEB_STATE, "session"):
        delattr(intranet._WEB_STATE, "session")
    try:
        assert intranet._web_getter()("http://10.0.0.5/", 0.5) == "resp"
        assert intranet._WEB_STATE.session is session
        assert not hasattr(session, "_aimy_scope_policy")

        policy = scope.ScopePolicy(["10.0.0.0/24"])
        assert intranet._web_session_get("http://10.0.0.5/", 0.5, policy) == "resp"
        assert getattr(session, "_aimy_scope_policy") is policy

        intranet._WEB_STATE.session = _FakeWebSession(fail=True)
        assert intranet._web_getter()("http://10.0.0.5/", 0.5) is None
    finally:
        if hasattr(intranet._WEB_STATE, "session"):
            delattr(intranet._WEB_STATE, "session")
    assert len(calls) >= 2


def test_probe_web_hosts_returns_empty_when_no_candidates():
    assert intranet.probe_web_hosts(["10.0.0.1"], {"10.0.0.1": [22]}) == {"10.0.0.1": []}


def test_run_arp_error_and_medium_low_risk(monkeypatch):
    monkeypatch.setattr(intranet, "get_local_networks", lambda: ["10.6.0.0/30"])

    def arp_boom():
        raise RuntimeError("arp unavailable")

    monkeypatch.setattr(intranet, "arp_scan", arp_boom)
    monkeypatch.setattr(intranet, "icmp_alive", lambda host, timeout=1.0: True)
    monkeypatch.setattr(intranet, "tcp_probe_alive", lambda host, ports=None, timeout=0.5: None)
    monkeypatch.setattr(
        intranet,
        "scan_ports",
        lambda hosts, ports, timeout=1.0, threads=200: {
            "10.6.0.1": [21, 23],
            "10.6.0.2": [8000],
        },
    )
    monkeypatch.setattr(
        intranet,
        "fingerprint_services",
        lambda hosts, open_map, **k: {
            "10.6.0.1": [{"port": 21, "service": "ftp", "risk": "medium", "tags": [], "notes": []}],
            "10.6.0.2": [
                {"port": 8000, "service": "http-alt", "risk": "low", "tags": [], "notes": []}
            ],
        },
    )
    monkeypatch.setattr(
        intranet, "probe_web_hosts", lambda hosts, open_map, **k: {h: [] for h in hosts}
    )
    report = intranet.run(targets=[], ports="21,23,8000", threads=2, connect_timeout=0.1, web=False)
    entries = {entry["host"]: entry for entry in report["hosts"]}
    assert set(entries) == {"10.6.0.1", "10.6.0.2"}
    assert entries["10.6.0.1"]["risk"] == "medium"
    assert entries["10.6.0.2"]["risk"] == "low"
    assert all("arp" not in entry["methods"] for entry in report["discovery"]["alive"])


def test_build_next_actions_full_mapping():
    host = "10.0.0.5"
    services = [
        {"port": 6379, "service": "redis", "protocol": "tcp", "tags": ["unauth_candidate"]},
        {"port": 11211, "service": "memcached", "protocol": "tcp", "tags": ["unauth_candidate"]},
        {"port": 2375, "service": "unknown", "protocol": "http", "tags": ["unauth_candidate"]},
        {"port": 2376, "service": "unknown", "protocol": "https", "tls": True, "tags": []},
        {"port": 445, "service": "microsoft-ds", "protocol": "tcp", "tags": []},
        {"port": 389, "service": "ldap", "protocol": "tcp", "tags": []},
        {"port": 22, "service": "ssh", "protocol": "tcp", "tags": []},
        {"port": 8080, "service": "http", "protocol": "http", "tags": [], "title": "App"},
        {
            "port": 9200,
            "service": "elasticsearch",
            "protocol": "http",
            "tags": ["unauth_candidate"],
        },
    ]
    web = [
        {"url": "http://10.0.0.5:8080/", "has_login": True},
        {"url": "http://10.0.0.5:9200/", "has_login": False},
        {"url": ""},
    ]
    actions = intranet.build_next_actions(host, [], services, web)
    by_key = {(a["command"], tuple(a["argv"])): a for a in actions}

    redis = by_key[("unauth", ("--host", "10.0.0.5:6379", "--service", "redis"))]
    assert redis["priority"] == "high"
    assert "疑似未授权" in redis["reason"]
    assert "unauth" in by_key[("unauth", ("--host", "10.0.0.5:9200", "--service", "es"))]["reason"]

    memcached = by_key[("kali", ("exec", "printf 'stats\\r\\n' | nc -w 3 10.0.0.5 11211"))]
    assert memcached["priority"] == "high"
    assert by_key[("kali", ("exec", "docker -H tcp://10.0.0.5:2375 ps"))]["priority"] == "high"
    docker_tls = by_key[("kali", ("exec", "docker -H https://10.0.0.5:2376 ps"))]
    assert docker_tls["priority"] == "medium"

    domain_actions = [a for a in actions if a["command"] == "domain"]
    assert len(domain_actions) == 1
    assert domain_actions[0]["argv"] == [host]
    assert domain_actions[0]["priority"] == "high"

    quickscan = [a for a in actions if a["command"] == "quickscan"]
    assert [a["argv"] for a in quickscan] == [["http://10.0.0.5:8080/"]]
    assert quickscan[0]["priority"] == "high"

    weakpass = [a for a in actions if a["command"] == "weakpass"]
    assert weakpass == [
        {
            "command": "weakpass",
            "argv": ["http://10.0.0.5:8080/"],
            "reason": "发现登录表单，检测默认/弱口令",
            "priority": "high",
        }
    ]
    ranks = [{"high": 0, "medium": 1, "low": 2}[a["priority"]] for a in actions]
    assert ranks == sorted(ranks)


def test_build_next_actions_port_fallback_and_empty():
    actions = intranet.build_next_actions("10.0.0.6", [6379, 22], [], [])
    assert [(a["command"], a["argv"], a["priority"]) for a in actions] == [
        ("unauth", ["--host", "10.0.0.6:6379", "--service", "redis"], "medium")
    ]
    assert "服务，运行未授权访问检测" in actions[0]["reason"]
    assert intranet.build_next_actions("10.0.0.6", [22], [{"port": 22, "service": "ssh"}], []) == []


def test_follow_unauth_targets_and_result(monkeypatch):
    from tools import unauth_scan

    seen = {}

    def fake_check(targets, threads=30, timeout=5.0):
        seen["targets"] = list(targets)
        seen["threads"] = threads
        seen["timeout"] = timeout
        return {
            "scanned": 2,
            "vulnerable": True,
            "findings": [{"service": "redis", "ip": "10.0.0.5", "port": 6379, "unauth": True}],
            "honeypots": [],
        }

    monkeypatch.setattr(unauth_scan, "check", fake_check)
    entries = [
        {
            "host": "10.0.0.5",
            "services": [
                {"port": 6379, "service": "redis"},
                {"port": 6379, "service": "redis"},
                {"port": 22, "service": "ssh"},
                {"port": 9200, "service": "elasticsearch"},
            ],
        }
    ]
    info = intranet._follow_unauth(entries, timeout=3.0, threads=8)
    assert seen == {
        "targets": ["redis://10.0.0.5:6379", "es://10.0.0.5:9200"],
        "threads": 8,
        "timeout": 3.0,
    }
    assert info["enabled"] is True
    assert info["scanned"] == 2
    assert info["vulnerable"] is True
    assert info["findings"] == [
        {"service": "redis", "ip": "10.0.0.5", "port": 6379, "unauth": True}
    ]
    assert info["honeypots"] == []
    assert info["error"] == ""


def test_follow_unauth_no_targets_and_error(monkeypatch):
    info = intranet._follow_unauth(
        [{"host": "10.0.0.5", "services": [{"port": 22, "service": "ssh"}]}]
    )
    assert info["targets"] == []
    assert info["error"] == ""
    assert info["enabled"] is True

    def boom(*args, **kwargs):
        raise RuntimeError("scan failed")

    monkeypatch.setattr("tools.unauth_scan.check", boom)
    err = intranet._follow_unauth(
        [{"host": "10.0.0.5", "services": [{"port": 6379, "service": "redis"}]}]
    )
    assert err["error"] == "scan failed"
    assert err["vulnerable"] is False
    assert err["targets"] == ["redis://10.0.0.5:6379"]


def test_run_follow_enabled_and_report_actions(monkeypatch):
    from tools import unauth_scan

    monkeypatch.setattr(intranet, "get_local_networks", lambda: ["10.4.0.0/30"])
    monkeypatch.setattr(intranet, "arp_scan", lambda: [])
    monkeypatch.setattr(intranet, "icmp_alive", lambda host, timeout=1.0: host == "10.4.0.1")
    monkeypatch.setattr(intranet, "tcp_probe_alive", lambda host, ports=None, timeout=0.5: None)
    monkeypatch.setattr(
        intranet,
        "scan_ports",
        lambda hosts, ports, timeout=1.0, threads=200: {
            host: ([6379] if host == "10.4.0.1" else []) for host in hosts
        },
    )

    def fake_fp(hosts, open_map, **kwargs):
        return {
            host: (
                [
                    {
                        "port": 6379,
                        "service": "redis",
                        "protocol": "tcp",
                        "tls": False,
                        "banner": "+PONG",
                        "version": "",
                        "server": "",
                        "title": "",
                        "tags": ["unauth_candidate"],
                        "risk": "high",
                        "notes": ["Redis 未授权"],
                    }
                ]
                if host == "10.4.0.1"
                else []
            )
            for host in hosts
        }

    monkeypatch.setattr(intranet, "fingerprint_services", fake_fp)
    monkeypatch.setattr(
        intranet, "probe_web_hosts", lambda hosts, open_map, **kwargs: {h: [] for h in hosts}
    )
    calls = []

    def fake_check(targets, threads=30, timeout=5.0):
        calls.append((list(targets), threads, timeout))
        return {
            "scanned": 1,
            "vulnerable": True,
            "findings": [{"service": "redis"}],
            "honeypots": [{"service": "redis", "honey": True}],
        }

    monkeypatch.setattr(unauth_scan, "check", fake_check)
    report = intranet.run(
        targets=[], ports="6379", threads=100, connect_timeout=0.1, web=False, follow=True
    )
    entries = {entry["host"]: entry for entry in report["hosts"]}
    redis_actions = [a for a in entries["10.4.0.1"]["next_actions"] if a["command"] == "unauth"]
    assert len(redis_actions) == 1
    assert redis_actions[0]["priority"] == "high"
    assert report["summary"]["action_counts"] == {"unauth": 1}
    assert report["summary"]["next_actions_total"] == 1
    follow = report["follow"]
    assert follow == {
        "enabled": True,
        "targets": ["redis://10.4.0.1:6379"],
        "scanned": 1,
        "vulnerable": True,
        "findings": [{"service": "redis"}],
        "honeypots": [{"service": "redis", "honey": True}],
        "error": "",
    }
    assert calls == [(["redis://10.4.0.1:6379"], 32, 3.0)]


def test_cli_intranet_passes_follow_flag(monkeypatch, capsys):
    import json

    captured = {}

    def fake_run(**kwargs):
        captured.update(kwargs)
        return {"targets": {"input": []}, "summary": {}}

    monkeypatch.setattr(intranet, "run", fake_run)
    code, out = _run_main(["--json", "intranet", "127.0.0.1", "--ports", "1", "--follow"], capsys)
    assert code == 0
    assert captured["follow"] is True
    assert captured["targets"] == ["127.0.0.1"]
    assert json.loads(out)["_meta"]["tool"] == "intranet"
