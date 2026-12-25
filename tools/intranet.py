"""Intranet asset discovery and service mapping.

Built for internal-network validation:

1. expand IP / CIDR / range / hostname targets (bounded by ``max_hosts``)
2. discover live hosts (ARP table + ICMP ping + TCP probe fallback)
3. scan ports with presets (common/top/web/db/ad) or custom ranges
4. fingerprint services (banner / HTTP / TLS / Redis / Memcached / MySQL)
5. probe web endpoints on discovered web ports (title / server / login form)
6. attach per-host ``next_actions`` pointing at built-in commands (unauth /
   domain / quickscan / weakpass / Kali); ``--follow`` optionally runs the
   read-only ``unauth`` checker against discovered middleware ports
7. summarise open services, risk, action counts and unauthenticated candidates

A scope policy restricted to the requested targets is activated for the whole
run so web probes (including redirects) cannot leave the given hosts.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import urllib3

from tools.internal_scan import _ping_command, arp_scan, get_local_networks
from tools.log_utils import get_logger
from tools.recon.port_scanner import COMMON_PORTS
from tools.scope import ScopePolicy, activate, attach, detach, reset

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = get_logger("intranet")

DEFAULT_THREADS = 200
DISCOVERY_TCP_PORTS = (445, 135, 139, 3389, 22, 80, 443, 8080)

PORT_PRESETS: Dict[str, List[int]] = {
    "top": [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        135,
        139,
        143,
        443,
        445,
        993,
        995,
        1433,
        1521,
        3306,
        3389,
        5432,
        5900,
        5985,
        6379,
        8080,
        8443,
        9000,
        9200,
        11211,
        15672,
        27017,
        50070,
    ],
    "common": [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        111,
        135,
        139,
        143,
        389,
        443,
        445,
        993,
        995,
        1433,
        1521,
        2049,
        2375,
        2376,
        3306,
        3389,
        5432,
        5555,
        5900,
        5985,
        5986,
        6379,
        6443,
        7001,
        7070,
        8000,
        8009,
        8080,
        8161,
        8200,
        8443,
        8500,
        8686,
        8761,
        8888,
        9000,
        9090,
        9092,
        9100,
        9200,
        10000,
        11211,
        15672,
        16379,
        27017,
        28017,
        50070,
        61616,
    ],
    "web": [80, 443, 8000, 8008, 8080, 8081, 8088, 8090, 8180, 8443, 8888, 9000, 9090, 9443, 10000],
    "db": [1433, 1521, 3306, 5432, 6379, 9042, 9200, 11211, 27017],
    "ad": [53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269, 5985, 5986, 9389],
}

TLS_PORTS = {443, 636, 993, 995, 2376, 5986, 6443, 7002, 8443, 9443}

HTTP_PORTS = {
    80,
    443,
    3000,
    5000,
    7001,
    8000,
    8001,
    8008,
    8080,
    8081,
    8082,
    8083,
    8084,
    8085,
    8086,
    8087,
    8088,
    8090,
    8180,
    8200,
    8443,
    8500,
    8888,
    9000,
    9001,
    9090,
    9200,
    9201,
    9443,
    10000,
    15672,
    18080,
    2375,
    2376,
    5985,
    5986,
    8161,
}

WEB_PORTS = set(HTTP_PORTS)

_UNAUTH_PORT_SERVICES = {
    6379: "redis",
    9200: "es",
    9201: "es",
    3306: "mysql",
    5432: "pg",
    27017: "mongo",
}
_UNAUTH_NAME_SERVICES = {
    "redis": "redis",
    "elasticsearch": "es",
    "mongodb": "mongo",
    "mongo": "mongo",
    "mysql": "mysql",
    "postgresql": "pg",
    "postgres": "pg",
    "pg": "pg",
}
_AD_PORTS = {88, 389, 445, 636, 3268, 3269}
_NON_WEB_PORTS = {2375, 2376, 5985, 5986, 9200, 9201}
_ACTION_PRIORITY = {"high": 0, "medium": 1, "low": 2}

HIGH_RISK_PORTS: Dict[int, str] = {
    135: "MSRPC",
    139: "NetBIOS",
    445: "SMB",
    1099: "Java RMI",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    2375: "Docker API (明文)",
    2376: "Docker API (TLS)",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM TLS",
    6379: "Redis",
    7001: "WebLogic",
    8009: "AJP",
    8161: "ActiveMQ",
    9042: "Cassandra",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    50070: "HDFS NameNode",
    61616: "ActiveMQ OpenWire",
}

MEDIUM_RISK_PORTS: Dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    389: "LDAP",
    8200: "Vault",
    8500: "Consul",
    8686: "JMX",
    9000: "Hadoop",
    9090: "Prometheus",
    9300: "Elasticsearch Transport",
    15672: "RabbitMQ",
}

_TARGET_SPLIT = re.compile(r"[\s,;]+")
_RANGE_FULL = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}$")
_RANGE_LAST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}$")
_NUMERIC_DOTTED = re.compile(r"^[\d.]+$")
_HOSTNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_PASSWORD_INPUT_RE = re.compile(r"<input[^>]+type=[\"']password[\"']", re.I)
_LOGIN_HINT_RE = re.compile(r"(login|signin|sign in|登录|wp-login|user/login|/login/)", re.I)

_WEB_STATE = threading.local()


def _host_sort_key(host: str) -> Tuple[int, int, str]:
    try:
        addr = ipaddress.ip_address(host)
        return (0, addr.version, "%010d" % int(addr) if addr.version == 4 else str(addr))
    except ValueError:
        return (1, 0, host)


def _split_target_tokens(targets: Iterable[str]) -> List[str]:
    tokens: List[str] = []
    for item in targets or []:
        if item is None:
            continue
        for token in _TARGET_SPLIT.split(str(item)):
            token = token.strip()
            if token and not token.startswith("#"):
                tokens.append(token)
    return tokens


def _range_hosts(token: str) -> Tuple[List[str], int]:
    if _RANGE_LAST.match(token):
        left, last = token.rsplit("-", 1)
        start = ipaddress.IPv4Address(left)
        octets = left.split(".")
        end = ipaddress.IPv4Address(".".join(octets[:3] + [last]))
    else:
        left, right = token.split("-", 1)
        start = ipaddress.IPv4Address(left)
        end = ipaddress.IPv4Address(right)
    if int(end) < int(start):
        raise ValueError("invalid target range (end before start): %s" % token)
    count = int(end) - int(start) + 1
    return [str(ipaddress.IPv4Address(v)) for v in range(int(start), int(end) + 1)], count


def _expand_token(token: str, remaining: int) -> Tuple[List[str], bool, str]:
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError as e:
            raise ValueError("invalid CIDR target: %s" % token) from e
        if network.num_addresses > remaining + 2:
            raise ValueError(
                "target %s expands to %d addresses, exceeds --max-hosts"
                % (token, network.num_addresses)
            )
        hosts = [str(host) for host in network.hosts()] or [str(network.network_address)]
        return hosts, False, str(network)

    if _RANGE_FULL.match(token) or _RANGE_LAST.match(token):
        try:
            hosts, count = _range_hosts(token)
        except ValueError as e:
            raise ValueError(str(e)) from e
        if count > remaining:
            raise ValueError(
                "target range %s expands to %d hosts, exceeds --max-hosts" % (token, count)
            )
        return hosts, False, ""

    try:
        ipaddress.ip_address(token)
        return [token], True, ""
    except ValueError:
        pass

    if _NUMERIC_DOTTED.match(token):
        raise ValueError("invalid IP address target: %s" % token)
    if not _HOSTNAME.match(token):
        raise ValueError("invalid target: %s" % token)
    try:
        infos = socket.getaddrinfo(token, None, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        raise ValueError("cannot resolve target hostname: %s" % token) from None
    resolved = list(dict.fromkeys(info[4][0] for info in infos if info[4]))
    if not resolved:
        raise ValueError("cannot resolve target hostname: %s" % token)
    return resolved, True, ""


def validate_target_specs(targets: Iterable[str], max_hosts: int = 1024) -> List[str]:
    """Syntax-check target specs without issuing DNS queries."""
    tokens = _split_target_tokens(targets)
    total = 0
    for token in tokens:
        if "/" in token:
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError as e:
                raise ValueError("invalid CIDR target: %s" % token) from e
            cost = network.num_addresses
        elif _RANGE_FULL.match(token) or _RANGE_LAST.match(token):
            try:
                _, cost = _range_hosts(token)
            except ValueError as e:
                raise ValueError(str(e)) from e
        else:
            try:
                ipaddress.ip_address(token)
                cost = 1
            except ValueError:
                if _NUMERIC_DOTTED.match(token):
                    raise ValueError("invalid IP address target: %s" % token) from None
                if not _HOSTNAME.match(token):
                    raise ValueError("invalid target: %s" % token) from None
                cost = 1
        total += cost
        if total > max_hosts:
            raise ValueError(
                "target expansion exceeds --max-hosts=%d (got at least %d)" % (max_hosts, total)
            )
    return tokens


def parse_targets(targets: Iterable[str], max_hosts: int = 1024) -> Dict[str, Any]:
    """Expand target specs into concrete hosts.

    Returns ``{"input", "hosts", "explicit", "networks"}`` where ``explicit``
    contains hosts given directly (IP/hostname) that should be scanned even if
    discovery gets no reply.
    """
    tokens = _split_target_tokens(targets)
    hosts: List[str] = []
    explicit: List[str] = []
    networks: List[str] = []
    seen = set()
    for token in tokens:
        remaining = max_hosts + 2 - len(hosts)
        expanded, is_explicit, network = _expand_token(token, remaining)
        if network:
            networks.append(network)
        if is_explicit:
            for host in expanded:
                if host not in explicit:
                    explicit.append(host)
        for host in expanded:
            if host not in seen:
                seen.add(host)
                hosts.append(host)
                if len(hosts) > max_hosts:
                    raise ValueError(
                        "target expansion yields more than --max-hosts=%d hosts" % max_hosts
                    )
    return {"input": tokens, "hosts": hosts, "explicit": explicit, "networks": networks}


def expand_targets(targets: Iterable[str], max_hosts: int = 1024) -> List[str]:
    return parse_targets(targets, max_hosts=max_hosts)["hosts"]


def expand_ports(ports: str = "", preset: str = "common") -> List[int]:
    """Parse ``22,80,8000-8100`` or fall back to a named preset."""
    if ports and ports.strip():
        result = set()
        for token in ports.split(","):
            token = token.strip()
            if not token:
                continue
            try:
                if "-" in token:
                    left, right = token.split("-", 1)
                    low, high = int(left), int(right)
                    if not (1 <= low <= high <= 65535):
                        raise ValueError("port range out of bounds: %s" % token)
                    result.update(range(low, high + 1))
                else:
                    value = int(token)
                    if not 1 <= value <= 65535:
                        raise ValueError("port out of bounds: %s" % token)
                    result.add(value)
            except ValueError as e:
                raise ValueError("invalid port spec: %s" % token) from e
        if not result:
            raise ValueError("empty port spec")
        return sorted(result)
    key = (preset or "common").strip().lower()
    if key not in PORT_PRESETS:
        raise ValueError("unknown port preset: %s" % preset)
    return sorted(PORT_PRESETS[key])


def icmp_alive(host: str, timeout: float = 1.0) -> bool:
    try:
        proc = subprocess.run(
            _ping_command(host, timeout),
            capture_output=True,
            text=True,
            timeout=timeout + 1,
        )
        return proc.returncode == 0
    except Exception:
        return False


def tcp_probe_alive(
    host: str, ports: Sequence[int] = DISCOVERY_TCP_PORTS, timeout: float = 0.5
) -> Optional[int]:
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((host, port)) == 0:
                return port
        except OSError:
            pass
        finally:
            sock.close()
    return None


def discover_hosts(
    hosts: Sequence[str],
    threads: int = 100,
    timeout: float = 0.6,
    use_icmp: bool = True,
    use_tcp: bool = True,
    use_arp: bool = True,
    arp_entries: Optional[Sequence[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Find live hosts with ARP, ICMP and TCP probe fallback."""
    host_set = set(hosts)
    found: Dict[str, Dict[str, Any]] = {
        host: {"host": host, "methods": [], "mac": ""} for host in hosts
    }
    if use_arp:
        entries = arp_entries if arp_entries is not None else arp_scan()
        for entry in entries or []:
            ip = entry.get("ip")
            if ip in host_set:
                found[ip]["mac"] = entry.get("mac", "")
                if "arp" not in found[ip]["methods"]:
                    found[ip]["methods"].append("arp")

    def _probe(host: str) -> Tuple[str, List[str]]:
        methods: List[str] = []
        if use_icmp and icmp_alive(host, timeout):
            methods.append("icmp")
        if use_tcp:
            port = tcp_probe_alive(host, timeout=min(timeout, 0.5))
            if port:
                methods.append("tcp:%d" % port)
        return host, methods

    if hosts and (use_icmp or use_tcp):
        with ThreadPoolExecutor(max_workers=max(1, min(threads, len(hosts)))) as ex:
            futures = [ex.submit(_probe, host) for host in hosts]
            for future in as_completed(futures):
                host, methods = future.result()
                for method in methods:
                    if method not in found[host]["methods"]:
                        found[host]["methods"].append(method)

    alive = [entry for entry in found.values() if entry["methods"]]
    alive.sort(key=lambda entry: _host_sort_key(entry["host"]))
    return alive


def tcp_open(host: str, port: int, timeout: float = 1.0) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def scan_ports(
    hosts: Sequence[str],
    ports: Sequence[int],
    timeout: float = 1.0,
    threads: int = DEFAULT_THREADS,
) -> Dict[str, List[int]]:
    """Connect-scan every host x port pair using one flat worker pool."""
    results: Dict[str, List[int]] = {host: [] for host in hosts}
    if not hosts or not ports:
        return results
    pairs = [(host, port) for host in hosts for port in ports]
    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futures = {ex.submit(tcp_open, host, port, timeout): (host, port) for host, port in pairs}
        for future in as_completed(futures):
            host, port = futures[future]
            try:
                if future.result():
                    results[host].append(port)
            except Exception:
                pass
    for host in results:
        results[host].sort()
    return results


def risk_for_port(port: int) -> str:
    if port in HIGH_RISK_PORTS:
        return "high"
    if port in MEDIUM_RISK_PORTS:
        return "medium"
    return "low"


def _raw_exchange(
    host: str,
    port: int,
    payload: bytes = b"",
    timeout: float = 1.0,
    tls: bool = False,
    recv_size: int = 4096,
) -> bytes:
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout)
        sock.settimeout(timeout)
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
            sock.settimeout(timeout)
        if payload:
            sock.sendall(payload)
        return sock.recv(recv_size)
    except (OSError, ssl.SSLError):
        return b""
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace") if data else ""


def _parse_http_response(data: bytes) -> Dict[str, Any]:
    text = data.decode("latin-1", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n") if head else []
    status = 0
    if lines:
        match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
        if match:
            status = int(match.group(1))
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    title = ""
    match = _TITLE_RE.search(body)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip()[:120]
    return {"status": status, "headers": headers, "body": body, "title": title}


def _json_dict(body: str) -> Dict[str, Any]:
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _parse_mysql_version(data: bytes) -> str:
    if len(data) < 8:
        return ""
    payload = data[4:]
    if payload[:1] in (b"\xff", b"\x00"):
        return ""
    end = payload.find(b"\x00", 1)
    if end <= 1:
        return ""
    version = payload[1:end].decode("latin-1", errors="replace").strip()
    return version[:60]


def _stub_service(port: int) -> Dict[str, Any]:
    return {
        "port": port,
        "service": str(COMMON_PORTS.get(port, "unknown")).lower(),
        "protocol": "https" if port in TLS_PORTS and port in HTTP_PORTS else "tcp",
        "tls": port in TLS_PORTS,
        "banner": "",
        "version": "",
        "server": "",
        "title": "",
        "tags": [],
        "risk": risk_for_port(port),
        "notes": [],
    }


def _mark_unauth(info: Dict[str, Any], note: str) -> None:
    if "unauth_candidate" not in info["tags"]:
        info["tags"].append("unauth_candidate")
    info["risk"] = "high"
    info["notes"].append(note)


def fingerprint_service(
    host: str, port: int, timeout: float = 1.0, banner_hint: str = ""
) -> Dict[str, Any]:
    """Identify the service on an open port with safe, read-only probes."""
    info = _stub_service(port)
    if banner_hint:
        info["banner"] = banner_hint[:200]

    if port == 6379:
        text = _decode(_raw_exchange(host, port, b"PING\r\n", timeout)).strip()
        if text:
            info["banner"] = text[:200]
        if "+PONG" in text:
            _mark_unauth(info, "Redis 未授权 (PING -> +PONG)")
        return info

    if port == 11211:
        text = _decode(_raw_exchange(host, port, b"version\r\n", timeout)).strip()
        if text:
            info["banner"] = text[:200]
        match = re.search(r"VERSION\s+(\S+)", text)
        if match:
            info["version"] = match.group(1)
            _mark_unauth(info, "Memcached 未授权 (version -> %s)" % match.group(1))
        return info

    if port == 3306:
        data = _raw_exchange(host, port, b"", timeout)
        version = _parse_mysql_version(data)
        if version:
            info["version"] = version
            info["banner"] = ("MySQL %s" % version)[:200]
        return info

    if port in (21, 22, 25, 110, 143, 587):
        text = _decode(_raw_exchange(host, port, b"", timeout)).strip()
        if text:
            info["banner"] = text[:200]
            if port == 22:
                match = re.search(r"SSH-[\d.]+-(\S+)", text)
                if match:
                    info["version"] = match.group(1)
        return info

    if port in HTTP_PORTS or port in TLS_PORTS:
        tls = port in TLS_PORTS
        info["protocol"] = "https" if tls else "http"
        path = "/version" if port in (2375, 2376) else "/"
        request = (
            "GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: aimy-intranet\r\nConnection: close\r\n\r\n"
            % (path, host)
        ).encode("ascii", errors="ignore")
        data = _raw_exchange(host, port, request, timeout, tls=tls)
        if data:
            parsed = _parse_http_response(data)
            info["server"] = parsed["headers"].get("server", "")
            info["title"] = parsed["title"]
            if parsed["status"]:
                info["banner"] = "HTTP %d" % parsed["status"]
                body = parsed["body"]
                if port in (2375, 2376) and parsed["status"] == 200:
                    payload = _json_dict(body)
                    if payload and ("ApiVersion" in payload or "Version" in payload):
                        _mark_unauth(info, "Docker Engine API 未授权 (GET /version 200)")
                        info["version"] = str(payload.get("Version", ""))[:40]
                elif port in (9200, 9201) and parsed["status"] == 200:
                    payload = _json_dict(body)
                    if payload and ("cluster_name" in payload or "version" in payload):
                        _mark_unauth(info, "Elasticsearch 未授权 (GET / 200)")
                        version = payload.get("version")
                        if isinstance(version, dict):
                            info["version"] = str(version.get("number", ""))[:40]
        return info

    if info["service"] == "unknown":
        request = (
            "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: aimy-intranet\r\nConnection: close\r\n\r\n"
            % host
        ).encode("ascii", errors="ignore")
        http_tls = False
        data = _raw_exchange(host, port, request, timeout)
        text = _decode(data)
        if not text.startswith("HTTP/"):
            tls_data = _raw_exchange(host, port, request, timeout, tls=True)
            if _decode(tls_data).startswith("HTTP/"):
                data = tls_data
                text = _decode(data)
                http_tls = True
            elif not text:
                text = _decode(tls_data)
        if text.startswith("HTTP/"):
            parsed = _parse_http_response(data)
            info["protocol"] = "https" if http_tls else "http"
            info["tls"] = http_tls
            info["server"] = parsed["headers"].get("server", "")
            info["title"] = parsed["title"]
            info["banner"] = "HTTP %d" % parsed["status"]
        elif text.strip():
            info["banner"] = text.strip()[:200]
        return info

    text = _decode(_raw_exchange(host, port, b"", timeout)).strip()
    if text:
        info["banner"] = text[:200]
    return info


def fingerprint_services(
    hosts: Sequence[str],
    open_map: Dict[str, List[int]],
    timeout: float = 1.0,
    threads: int = 100,
    banner: bool = True,
) -> Dict[str, List[Dict[str, Any]]]:
    results: Dict[str, List[Dict[str, Any]]] = {host: [] for host in hosts}
    if not banner:
        for host in hosts:
            results[host] = [_stub_service(port) for port in open_map.get(host, [])]
        return results
    pairs = [(host, port) for host in hosts for port in open_map.get(host, [])]
    if not pairs:
        return results
    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(pairs)))) as ex:
        futures = {
            ex.submit(fingerprint_service, host, port, timeout): host for host, port in pairs
        }
        for future in as_completed(futures):
            host = futures[future]
            try:
                results[host].append(future.result())
            except Exception as e:
                logger.debug("fingerprint %s: %s", host, e)
    for host in results:
        results[host].sort(key=lambda item: item["port"])
    return results


def _header(headers: Any, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    try:
        for key, value in headers.items():
            if str(key).lower() == target:
                return str(value)
    except Exception:
        pass
    try:
        return str(headers.get(name, "") or "")
    except Exception:
        return ""


def probe_web(
    host: str,
    port: int,
    timeout: float = 3.0,
    getter: Optional[Callable[[str, float], Any]] = None,
    path: str = "/",
) -> Optional[Dict[str, Any]]:
    """Request a web endpoint (http or https) and extract title/server/login hints."""
    if getter is None:
        getter = _web_getter()
    preferred = "https" if port in TLS_PORTS else "http"
    schemes = [preferred, "http" if preferred == "https" else "https"]
    for scheme in schemes:
        url = "%s://%s:%d%s" % (scheme, host, port, path)
        try:
            response = getter(url, timeout)
        except Exception:
            response = None
        if response is None:
            continue
        status = int(getattr(response, "status_code", 0) or 0)
        headers = getattr(response, "headers", {}) or {}
        body = (getattr(response, "text", "") or "")[:200000]
        title = ""
        match = _TITLE_RE.search(body)
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()[:120]
        return {
            "url": url,
            "final_url": str(getattr(response, "url", url) or url)[:300],
            "status": status,
            "server": _header(headers, "Server")[:120],
            "powered_by": _header(headers, "X-Powered-By")[:120],
            "title": title,
            "has_login": bool(_PASSWORD_INPUT_RE.search(body) or _LOGIN_HINT_RE.search(body)),
            "https": scheme == "https",
        }
    return None


def _web_session_get(url: str, timeout: float, policy: Optional[ScopePolicy] = None) -> Any:
    session = getattr(_WEB_STATE, "session", None)
    if session is None:
        from tools._session import make_session

        session = make_session(verify=False)
        _WEB_STATE.session = session
    if policy is not None:
        attach(session, policy=policy)
    else:
        detach(session)
    return session.get(url, timeout=timeout, verify=False, allow_redirects=True)


def _web_getter(policy: Optional[ScopePolicy] = None) -> Callable[[str, float], Any]:
    def _get(url: str, timeout: float) -> Any:
        try:
            return _web_session_get(url, timeout, policy)
        except Exception:
            return None

    return _get


def probe_web_hosts(
    hosts: Sequence[str],
    open_map: Dict[str, List[int]],
    services_map: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    timeout: float = 3.0,
    threads: int = 50,
    policy: Optional[ScopePolicy] = None,
    getter: Optional[Callable[[str, float], Any]] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    results: Dict[str, List[Dict[str, Any]]] = {host: [] for host in hosts}
    targets: List[Tuple[str, int]] = []
    for host in hosts:
        candidates = {port for port in open_map.get(host, []) if port in WEB_PORTS}
        for service in (services_map or {}).get(host, []):
            if service.get("protocol") in ("http", "https"):
                candidates.add(service["port"])
        for port in sorted(candidates):
            targets.append((host, port))
    if not targets:
        return results
    active_getter = getter if getter is not None else _web_getter(policy)

    def _one(host: str, port: int) -> Tuple[str, Optional[Dict[str, Any]]]:
        return host, probe_web(host, port, timeout=timeout, getter=active_getter)

    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(targets)))) as ex:
        futures = [ex.submit(_one, host, port) for host, port in targets]
        for future in as_completed(futures):
            host, outcome = future.result()
            if outcome:
                results[host].append(outcome)
    for host in results:
        results[host].sort(key=lambda item: item["url"])
    return results


def _unauth_service_for(port: int, service: str = "") -> str:
    name = (service or "").strip().lower()
    if name in _UNAUTH_NAME_SERVICES:
        return _UNAUTH_NAME_SERVICES[name]
    return _UNAUTH_PORT_SERVICES.get(port, "")


def build_next_actions(
    host: str,
    ports: Sequence[int],
    services: Sequence[Dict[str, Any]],
    web: Sequence[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Suggest concrete built-in CLI follow-ups for one scanned host."""
    actions: List[Dict[str, str]] = []
    seen = set()

    def add(command: str, argv: Sequence[str], reason: str, priority: str = "medium") -> None:
        key = (command, tuple(argv))
        if key in seen:
            return
        seen.add(key)
        actions.append(
            {
                "command": command,
                "argv": list(argv),
                "reason": reason,
                "priority": priority,
            }
        )

    covered = {int(item.get("port", 0) or 0) for item in services or []}
    combined = list(services or []) + [
        {"port": port} for port in (ports or []) if port not in covered
    ]
    for service in combined:
        port = int(service.get("port", 0) or 0)
        name = str(service.get("service", "") or "")
        proto = str(service.get("protocol", "") or "")
        tags = service.get("tags") or []
        candidate = "unauth_candidate" in tags
        unauth_svc = _unauth_service_for(port, name)
        if unauth_svc:
            reason = (
                "%s 疑似未授权访问，运行 unauth 二次验证" % (name or unauth_svc)
                if candidate
                else "%s 服务，运行未授权访问检测" % (name or unauth_svc)
            )
            add(
                "unauth",
                ["--host", "%s:%d" % (host, port), "--service", unauth_svc],
                reason,
                "high" if candidate else "medium",
            )
        if port in (2375, 2376):
            scheme = "https" if port == 2376 or service.get("tls") else "tcp"
            add(
                "kali",
                ["exec", "docker -H %s://%s:%d ps" % (scheme, host, port)],
                "Docker API 暴露：列出容器验证未授权",
                "high" if candidate else "medium",
            )
        if port == 11211:
            add(
                "kali",
                ["exec", "printf 'stats\\r\\n' | nc -w 3 %s %d" % (host, port)],
                "Memcached 暴露：读取 stats 验证未授权",
                "high" if candidate else "medium",
            )
        if port in _AD_PORTS:
            add(
                "domain",
                [host],
                "发现 AD/SMB/LDAP 服务，运行域渗透审计(LDAP/Kerberos/SMB/ADCS)",
                "high",
            )
        webish = proto in ("http", "https") or port in WEB_PORTS
        if webish and port not in _NON_WEB_PORTS:
            tls = proto == "https" or bool(service.get("tls")) or port in TLS_PORTS
            url = "%s://%s:%d/" % ("https" if tls else "http", host, port)
            add(
                "quickscan",
                [url],
                "Web 服务(%s)，运行快速漏洞扫描" % (name or port),
                "high" if service.get("title") else "medium",
            )

    for entry in web or []:
        url = str(entry.get("url") or "").strip()
        if not url:
            continue
        parsed = urlsplit(url)
        if parsed.port in _NON_WEB_PORTS:
            continue
        add(
            "quickscan",
            [url],
            "Web 服务，运行快速漏洞扫描",
            "high" if entry.get("has_login") else "medium",
        )
        if entry.get("has_login"):
            add("weakpass", [url], "发现登录表单，检测默认/弱口令", "high")

    actions.sort(key=lambda item: _ACTION_PRIORITY.get(item["priority"], 3))
    return actions


def _follow_unauth(
    host_entries: Sequence[Dict[str, Any]], timeout: float = 3.0, threads: int = 32
) -> Dict[str, Any]:
    """Run the existing unauth checker against discovered middleware ports."""
    targets: List[str] = []
    for entry in host_entries or []:
        for service in entry.get("services", []) or []:
            port = int(service.get("port", 0) or 0)
            svc = _unauth_service_for(port, str(service.get("service", "") or ""))
            if not svc:
                continue
            target = "%s://%s:%d" % (svc, entry.get("host", ""), port)
            if target not in targets:
                targets.append(target)
    info: Dict[str, Any] = {
        "enabled": True,
        "targets": targets,
        "scanned": 0,
        "vulnerable": False,
        "findings": [],
        "honeypots": [],
        "error": "",
    }
    if not targets:
        return info
    try:
        from tools import unauth_scan

        result = unauth_scan.check(targets, threads=threads, timeout=timeout)
    except Exception as e:
        info["error"] = str(e)
        return info
    info["scanned"] = int(result.get("scanned", 0) or 0)
    info["vulnerable"] = bool(result.get("vulnerable"))
    info["findings"] = list(result.get("findings", []) or [])
    info["honeypots"] = list(result.get("honeypots", []) or [])
    return info


def _summarise(host_entries: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    service_counts: Dict[str, int] = {}
    risk_counts = {"high": 0, "medium": 0, "low": 0}
    action_counts: Dict[str, int] = {}
    unauth: List[Dict[str, Any]] = []
    high_hosts: List[str] = []
    total_open = 0
    hosts_with_ports = 0
    for host in host_entries:
        if host["open_ports"]:
            hosts_with_ports += 1
        total_open += len(host["open_ports"])
        if host["risk"] == "high":
            high_hosts.append(host["host"])
        for action in host.get("next_actions", []) or []:
            command = action.get("command", "")
            action_counts[command] = action_counts.get(command, 0) + 1
        for service in host["services"]:
            name = service.get("service") or "unknown"
            service_counts[name] = service_counts.get(name, 0) + 1
            risk = service.get("risk", "low")
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
            if "unauth_candidate" in service.get("tags", []):
                evidence = "; ".join(service.get("notes", [])) or "open service"
                unauth.append(
                    {
                        "host": host["host"],
                        "port": service["port"],
                        "service": name,
                        "evidence": evidence,
                    }
                )
    return {
        "alive_hosts": len(host_entries),
        "hosts_with_open_ports": hosts_with_ports,
        "open_ports": total_open,
        "service_counts": dict(sorted(service_counts.items())),
        "risk_counts": risk_counts,
        "high_risk_hosts": high_hosts,
        "unauth_candidates": unauth,
        "action_counts": dict(sorted(action_counts.items())),
        "next_actions_total": sum(action_counts.values()),
    }


def run(
    targets: Optional[Sequence[str]] = None,
    ports: str = "",
    preset: str = "common",
    threads: int = DEFAULT_THREADS,
    connect_timeout: float = 1.0,
    web_timeout: float = 3.0,
    max_hosts: int = 1024,
    discovery: bool = True,
    icmp: bool = True,
    tcp_discovery: bool = True,
    arp: bool = True,
    banner: bool = True,
    web: bool = True,
    follow: bool = False,
) -> Dict[str, Any]:
    """Run the full intranet workflow and return a structured report."""
    tokens = _split_target_tokens(targets or [])
    if not tokens:
        tokens = get_local_networks()
    parsed = parse_targets(tokens, max_hosts=max_hosts)
    hosts: List[str] = parsed["hosts"]
    explicit = set(parsed["explicit"])
    port_list = expand_ports(ports, preset)

    policy = ScopePolicy(
        entries=list(tokens) + list(parsed["networks"]) + hosts,
        allow_private=True,
    )
    scope_token = activate(policy)
    try:
        arp_entries: List[Dict[str, Any]] = []
        if discovery and arp:
            try:
                arp_entries = arp_scan()
            except Exception as e:
                logger.debug("arp scan: %s", e)

        if discovery:
            discovered = discover_hosts(
                hosts,
                threads=threads,
                timeout=min(max(connect_timeout, 0.2), 1.0),
                use_icmp=icmp,
                use_tcp=tcp_discovery,
                use_arp=arp,
                arp_entries=arp_entries,
            )
        else:
            discovered = []

        mac_by_host = {entry["host"]: entry.get("mac", "") for entry in discovered}
        methods_by_host = {entry["host"]: list(entry["methods"]) for entry in discovered}
        alive_hosts: List[str] = [entry["host"] for entry in discovered]
        seen_alive = set(alive_hosts)
        for host in hosts:
            if host in explicit or not discovery:
                if host not in seen_alive:
                    alive_hosts.append(host)
                    seen_alive.add(host)
                    methods_by_host[host] = ["assume-alive"] if not discovery else ["explicit"]
                    mac_by_host.setdefault(host, "")

        alive_hosts.sort(key=_host_sort_key)

        open_map = scan_ports(
            alive_hosts,
            port_list,
            timeout=connect_timeout,
            threads=max(1, threads),
        )
        services_map = fingerprint_services(
            alive_hosts,
            open_map,
            timeout=connect_timeout,
            threads=max(1, min(threads, 128)),
            banner=banner,
        )
        web_map: Dict[str, List[Dict[str, Any]]] = {host: [] for host in alive_hosts}
        if web:
            web_map = probe_web_hosts(
                alive_hosts,
                open_map,
                services_map=services_map,
                timeout=web_timeout,
                threads=max(1, min(threads, 64)),
                policy=policy,
            )

        host_entries = []
        for host in alive_hosts:
            services = services_map.get(host, [])
            risks = [service.get("risk", "low") for service in services]
            if "high" in risks:
                host_risk = "high"
            elif "medium" in risks:
                host_risk = "medium"
            elif services:
                host_risk = "low"
            else:
                host_risk = "none"
            host_entries.append(
                {
                    "host": host,
                    "alive": True,
                    "methods": methods_by_host.get(host, []),
                    "mac": mac_by_host.get(host, ""),
                    "open_ports": open_map.get(host, []),
                    "services": services,
                    "web": web_map.get(host, []),
                    "risk": host_risk,
                    "high_risk_ports": [
                        service["port"] for service in services if service.get("risk") == "high"
                    ],
                    "next_actions": build_next_actions(
                        host,
                        open_map.get(host, []),
                        services,
                        web_map.get(host, []),
                    ),
                }
            )

        if follow:
            follow_info = _follow_unauth(
                host_entries,
                timeout=max(float(connect_timeout), 3.0),
                threads=max(1, min(threads, 32)),
            )
        else:
            follow_info = {
                "enabled": False,
                "targets": [],
                "scanned": 0,
                "vulnerable": False,
                "findings": [],
                "honeypots": [],
                "error": "",
            }

        discovery_entries = [
            {"host": entry["host"], "methods": entry["methods"], "mac": entry.get("mac", "")}
            for entry in discovered
        ]
        return {
            "targets": {
                "input": tokens,
                "networks": parsed["networks"],
                "hosts_total": len(hosts),
                "hosts_explicit": len(explicit),
                "ports": port_list,
            },
            "scope": {"entries": policy.entries, "allow_private": True},
            "discovery": {
                "enabled": discovery,
                "methods": {
                    "icmp": bool(discovery and icmp),
                    "tcp": bool(discovery and tcp_discovery),
                    "arp": bool(discovery and arp),
                },
                "alive": discovery_entries,
            },
            "hosts": host_entries,
            "summary": _summarise(host_entries),
            "follow": follow_info,
        }
    finally:
        reset(scope_token)
