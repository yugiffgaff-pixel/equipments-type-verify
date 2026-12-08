"""IPv4 范围解析，以及从本机网卡配置里推测可扫描网段。"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, replace


HOST_LIMIT = 4096


class RangeError(ValueError):
    """用户输入的扫描范围无法使用。"""


@dataclass(frozen=True)
class LocalSubnet:
    ip: str
    prefix: int
    network: str
    start: str
    end: str
    label: str
    truncated: bool
    host_count: int
    assumed_prefix: bool = False


def parse_ipv4(text: str) -> ipaddress.IPv4Address:
    raw = (text or "").strip()
    try:
        return ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError as exc:
        raise RangeError(f"无效的 IPv4 地址：{raw or '（空）'}") from exc


def expand_span(start: str, end: str, limit: int = HOST_LIMIT) -> list[str]:
    first = parse_ipv4(start)
    last = parse_ipv4(end)
    if int(last) < int(first):
        raise RangeError("结束 IP 不能小于起始 IP。")
    count = int(last) - int(first) + 1
    if count > limit:
        raise RangeError(f"这个范围有 {count} 个地址，超过一次扫描的上限 {limit}。请缩小范围。")
    return [str(ipaddress.IPv4Address(i)) for i in range(int(first), int(last) + 1)]


def expand_cidr(cidr: str, limit: int = HOST_LIMIT) -> list[str]:
    raw = (cidr or "").strip()
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise RangeError("请输入 IPv4 网段，例如 192.168.1.0/24。") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise RangeError("当前版本只扫描 IPv4。")
    if network.prefixlen >= 31:
        hosts = list(network)
    else:
        hosts = list(network.hosts())
    if not hosts:
        raise RangeError("这个网段里没有可扫描的主机地址。")
    if len(hosts) > limit:
        raise RangeError(
            f"网段 {network} 有 {len(hosts)} 个主机地址，超过一次扫描的上限 {limit}。请缩小范围。"
        )
    return [str(host) for host in hosts]


def _valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        return False
    return True


def _usable_host(text: str) -> bool:
    if not _valid_ipv4(text):
        return False
    addr = ipaddress.IPv4Address(text)
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        return False
    if addr.is_link_local:
        return False
    return True


def make_subnet(ip: str, mask_or_prefix: str, label: str = "") -> LocalSubnet | None:
    try:
        if mask_or_prefix.isdigit() and 0 <= int(mask_or_prefix) <= 32:
            iface = ipaddress.IPv4Interface(f"{ip}/{int(mask_or_prefix)}")
        else:
            iface = ipaddress.IPv4Interface(f"{ip}/{mask_or_prefix}")
    except (ipaddress.AddressValueError, ValueError):
        return None
    network = iface.network
    if int(network.prefixlen) >= 31:
        real_hosts = list(network)
    else:
        real_hosts = list(network.hosts())
    if not real_hosts:
        return None
    truncated = False
    scan_hosts = real_hosts
    if len(real_hosts) > HOST_LIMIT:
        sliced = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        scan_hosts = list(sliced.hosts())
        truncated = True
    return LocalSubnet(
        ip=str(iface.ip),
        prefix=int(network.prefixlen),
        network=str(network),
        start=str(scan_hosts[0]),
        end=str(scan_hosts[-1]),
        label=(label or "").strip(),
        truncated=truncated,
        host_count=len(scan_hosts),
    )


def parse_ipconfig(text: str) -> list[LocalSubnet]:
    """解析 Windows ipconfig 输出。中文和英文系统都能用，只认地址和掩码的先后顺序。"""
    blocks = re.split(r"(?:\r?\n){2,}", text)
    found: list[LocalSubnet] = []
    seen: set[str] = set()
    for block in blocks:
        host = None
        mask = None
        label = ""
        for line in block.splitlines():
            if not label and line.strip() and not re.search(r"\d+\.\d+\.\d+\.\d+", line):
                label = line.strip()[:48]
            ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
            if not ips:
                continue
            value = ips[-1]
            if not _valid_ipv4(value):
                continue
            if value.startswith("255."):
                if host and mask is None:
                    mask = value
            elif host is None and _usable_host(value):
                host = value
        if not host or not mask:
            continue
        item = make_subnet(host, mask, label)
        if item and item.network not in seen:
            seen.add(item.network)
            found.append(item)
    return found


def parse_ip_addr(text: str) -> list[LocalSubnet]:
    """解析 `ip -4 -o addr show`。"""
    found: list[LocalSubnet] = []
    seen: set[str] = set()
    pattern = re.compile(
        r"\d+:\s+(?P<iface>\S+)\s+inet\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})/(?P<prefix>\d+)"
    )
    for match in pattern.finditer(text):
        iface = match.group("iface")
        ip = match.group("ip")
        if iface == "lo" or not _usable_host(ip):
            continue
        item = make_subnet(ip, match.group("prefix"), iface)
        if item and item.network not in seen:
            seen.add(item.network)
            found.append(item)
    return found


def order_subnets(items: list[LocalSubnet], preferred_ip: str) -> list[LocalSubnet]:
    if not preferred_ip:
        return list(items)

    def rank(item: LocalSubnet) -> tuple[int, str]:
        return (0 if item.ip == preferred_ip else 1, item.ip)

    return sorted(items, key=rank)


def network_of(item: LocalSubnet) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(item.network, strict=False)


def discover_local_subnets() -> list[LocalSubnet]:
    """读取本机 IPv4 地址和掩码。读不到掩码时，按本机地址估计一个 /24。"""
    import os
    import platform
    import subprocess

    system = platform.system().lower()
    command = ["ipconfig"] if system == "windows" else ["ip", "-4", "-o", "addr", "show"]
    kwargs: dict = {"capture_output": True, "timeout": 8, "check": False}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        kwargs["startupinfo"] = startup
    found: list[LocalSubnet] = []
    try:
        completed = subprocess.run(command, **kwargs)
    except (OSError, subprocess.TimeoutExpired):
        completed = None
    if completed is not None:
        text = _decode_command_output(completed.stdout or b"")
        found = parse_ipconfig(text) if system == "windows" else parse_ip_addr(text)
    if found:
        return found
    guessed = _guess_local_ip()
    if not guessed:
        return []
    item = make_subnet(guessed, "24", "掩码未知，按 /24 估计")
    if item is None:
        return []
    return [replace(item, assumed_prefix=True)]


def _guess_local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        ip = sock.getsockname()[0]
    except OSError:
        return ""
    finally:
        sock.close()
    if _usable_host(ip):
        return ip
    return ""


def _decode_command_output(raw: bytes) -> str:
    import os

    if os.name == "nt":
        for encoding in ("gbk", "utf-8", "latin1"):
            try:
                return raw.decode(encoding)
            except UnicodeDecodeError:
                continue
    return raw.decode("utf-8", "replace")


def on_link(ip: str, networks: list[ipaddress.IPv4Network]) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False
    return any(addr in network for network in networks)
