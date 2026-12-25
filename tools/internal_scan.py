import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

from tools.log_utils import get_logger
from tools.recon.port_scanner import _scan_port

logger = get_logger("internal_scan")


def _ping_command(host: str, timeout: float) -> List[str]:
    if platform.system().lower() == "windows":
        return ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), host]
    return ["ping", "-c1", "-W", str(max(1, int(timeout))), host]


def ping_sweep(subnet: str, timeout: float = 2.0, threads: int = 50) -> List[str]:
    alive = []
    net = ipaddress.ip_network(subnet, strict=False)
    hosts = [str(h) for h in net.hosts()][:254]

    def _ping(host: str) -> Optional[str]:
        try:
            r = subprocess.run(
                _ping_command(host, timeout),
                capture_output=True,
                text=True,
                timeout=timeout + 1,
            )
            if r.returncode == 0:
                return host
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_ping, h): h for h in hosts}
        for f in as_completed(futures):
            r = f.result()
            if r:
                alive.append(r)
    return sorted(alive, key=lambda x: [int(o) for o in x.split(".")])


def arp_scan(interface: str = "") -> List[Dict]:
    entries = []
    try:
        r = subprocess.run(
            ["arp", "-a", interface] if interface else ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        mac_pattern = r"((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})"
        for line in r.stdout.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?" + mac_pattern, line)
            if m:
                entries.append({"ip": m.group(1), "mac": m.group(2)})
    except Exception as e:
        logger.debug("arp scan: %s", e)
    seen = set()
    unique = []
    for e in entries:
        if e["ip"] not in seen:
            seen.add(e["ip"])
            unique.append(e)
    return unique


def _is_ignored_local_ip(ip: str) -> bool:
    return (
        ip.startswith("127.") or ip.startswith("169.254.") or ip in ("0.0.0.0", "255.255.255.255")
    )


def _network_from_ip(ip: str, prefix_or_mask: str = "24") -> str:
    try:
        return str(ipaddress.IPv4Network("%s/%s" % (ip, prefix_or_mask), strict=False))
    except ValueError:
        return ""


def _parse_windows_ipconfig(text: str) -> List[str]:
    nets = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if "IPv4" not in line:
            continue
        match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
        if not match:
            continue
        ip = match.group(1)
        if _is_ignored_local_ip(ip):
            continue
        mask = "255.255.255.0"
        for nxt in lines[index + 1 : index + 4]:
            if "Subnet Mask" in nxt or "子网掩码" in nxt:
                mask_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", nxt)
                if mask_match:
                    mask = mask_match.group(1)
                break
        net = _network_from_ip(ip, mask)
        if net:
            nets.append(net)
    return nets


def _parse_ip_addr(text: str) -> List[str]:
    nets = []
    skip_iface = ("lo", "docker", "br-", "veth", "virbr", "tun", "tap", "zt")
    current = ""
    for line in text.splitlines():
        iface = re.match(r"^\d+:\s+([^:@]+)", line)
        if iface:
            current = iface.group(1).strip()
            continue
        if current.startswith(skip_iface):
            continue
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
        if not match:
            continue
        ip, prefix = match.group(1), match.group(2)
        if _is_ignored_local_ip(ip):
            continue
        net = _network_from_ip(ip, prefix)
        if net:
            nets.append(net)
    return nets


def _parse_ifconfig(text: str) -> List[str]:
    nets = []
    for line in text.splitlines():
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", line)
        if not match:
            continue
        ip = match.group(1)
        if _is_ignored_local_ip(ip):
            continue
        mask_match = re.search(r"(?:netmask|Mask:)\s*(\d+\.\d+\.\d+\.\d+|0x[0-9a-fA-F]+)", line)
        prefix = "24"
        if mask_match:
            raw = mask_match.group(1)
            if raw.startswith("0x"):
                try:
                    prefix = str(bin(int(raw, 16)).count("1"))
                except ValueError:
                    prefix = "24"
            else:
                prefix = raw
        net = _network_from_ip(ip, prefix)
        if net:
            nets.append(net)
    return nets


def get_local_networks() -> List[str]:
    nets: List[str] = []

    def _add(net: str) -> None:
        if net and net not in nets:
            nets.append(net)

    try:
        hostname = socket.gethostname()
        for addr in socket.gethostbyname_ex(hostname)[2]:
            if _is_ignored_local_ip(addr):
                continue
            _add(_network_from_ip(addr, "24"))
    except Exception:
        pass
    try:
        if platform.system().lower() == "windows":
            r = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5)
            for net in _parse_windows_ipconfig(r.stdout or ""):
                _add(net)
        else:
            for cmd, parser in (
                (["ip", "-4", "addr"], _parse_ip_addr),
                (["ifconfig"], _parse_ifconfig),
            ):
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                except Exception:
                    continue
                if r.returncode != 0 or not r.stdout:
                    continue
                for net in parser(r.stdout):
                    _add(net)
                if nets:
                    break
    except Exception:
        pass
    return nets or ["192.168.1.0/24", "10.0.0.0/24", "172.16.0.0/24"]


def scan_host(
    host: str, ports: Optional[List[int]] = None, timeout: float = 2.0, threads: int = 100
) -> Dict:
    if ports is None:
        ports = [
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
        ]
    results = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_scan_port, host, p, timeout): p for p in ports}
        for f in as_completed(futures):
            r = f.result()
            if r and r["state"] == "open":
                results.append(r)
    results.sort(key=lambda x: x["port"])
    return {"host": host, "open_ports": results, "count": len(results)}


def full_network_scan(subnet: str = "", ports: Optional[List[int]] = None) -> Dict:
    if not subnet:
        nets = get_local_networks()
        if nets:
            subnet = nets[0]
    result = {"subnet": subnet, "alive_hosts": [], "scan_results": []}
    result["alive_hosts"] = ping_sweep(subnet, timeout=1.5)
    result["arp_entries"] = arp_scan()
    arp_ips = {e["ip"] for e in result["arp_entries"]}
    all_hosts = list(dict.fromkeys(result["alive_hosts"] + list(arp_ips)))
    for host in all_hosts:
        scan = scan_host(host, ports, timeout=1.5)
        if scan["count"] > 0:
            result["scan_results"].append(scan)
    result["total_alive"] = len(all_hosts)
    result["total_open_ports"] = sum(s["count"] for s in result["scan_results"])
    return result
