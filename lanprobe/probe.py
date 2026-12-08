"""对本机有权访问的局域网做常规发现：Ping、ARP、端口和服务名称。"""

from __future__ import annotations

import http.client
import os
import platform
import re
import select
import socket
import subprocess
import threading
import uuid
from dataclasses import dataclass, field

from lanprobe.models import Evidence
from lanprobe.oui import is_locally_administered, lookup_vendor, normalize_mac
from lanprobe.parsers import (
    build_nbstat_request,
    build_snmp_get_sysdescr,
    cert_strings,
    decode_http_body,
    html_title,
    parse_ip_neigh,
    parse_mdns,
    parse_nbns,
    parse_snmp_string,
    parse_ssdp,
    parse_upnp_xml,
    parse_windows_arp,
    parse_wsd,
    visible_text,
)

TCP_PORTS = (
    21,
    22,
    23,
    80,
    81,
    135,
    139,
    443,
    445,
    515,
    548,
    554,
    631,
    1883,
    3389,
    5000,
    5001,
    5900,
    8000,
    8080,
    8081,
    8291,
    8443,
    8554,
    8728,
    9100,
    32400,
    34567,
    37777,
    62078,
)
HTTP_PORTS = (80, 443, 81, 5000, 5001, 8000, 8080, 8081, 8443, 8888, 32400)
TLS_FIRST = {443, 8443, 5001}
BANNER_PORTS = {21, 22, 23}
RTSP_PORTS = {554, 8554}
FALLBACK_PORTS = (80, 443, 22, 445, 9100, 554, 8000, 62078)

SSDP_SEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 1\r\n"
    "ST: ssdp:all\r\n"
    "\r\n"
).encode("ascii")

WSD_PROBE = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>
    <wsa:MessageID>urn:uuid:{uuid.uuid4()}</wsa:MessageID>
  </soap:Header>
  <soap:Body>
    <wsd:Probe>
      <wsd:Types>wsdp:Device</wsd:Types>
    </wsd:Probe>
  </soap:Body>
</soap:Envelope>""".encode("utf-8")

MDNS_QUERIES = (
    "_services._dns-sd._udp.local",
    "_googlecast._tcp.local",
    "_ipp._tcp.local",
    "_hap._tcp.local",
    "_airplay._tcp.local",
    "_apple-mobdev2._tcp.local",
    "_smb._tcp.local",
    "_miio._tcp.local",
    "_androidtvremote2._tcp.local",
    "_workstation._tcp.local",
)


def ping_host(ip: str, timeout_ms: int) -> tuple[bool, int | None]:
    system = platform.system().lower()
    if system == "windows":
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        seconds = max(1, int((timeout_ms + 999) / 1000))
        command = ["ping", "-c", "1", "-W", str(seconds), ip]
    try:
        code, text = _run(command, timeout_ms / 1000 + 2)
    except (subprocess.TimeoutExpired, OSError):
        return False, None
    ttl = None
    match = re.search(r"ttl[=:](\d+)", text, re.I)
    if match:
        ttl = int(match.group(1))
    return code == 0, ttl


def read_arp_table() -> dict[str, str]:
    system = platform.system().lower()
    if system == "windows":
        try:
            _code, text = _run(["arp", "-a"], 8)
        except (subprocess.TimeoutExpired, OSError):
            return {}
        return parse_windows_arp(text)
    try:
        _code, text = _run(["ip", "neigh", "show"], 5)
    except (subprocess.TimeoutExpired, OSError):
        text = ""
    if text.strip():
        return parse_ip_neigh(text)
    try:
        with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as handle:
            return parse_ip_neigh("") or _parse_proc(handle.read())
    except OSError:
        return {}


def _parse_proc(text: str) -> dict[str, str]:
    from lanprobe.parsers import parse_proc_arp

    return parse_proc_arp(text)


def preferred_local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]
    except OSError:
        return ""
    finally:
        sock.close()


def tcp_alive(ip: str, timeout: float, stop: threading.Event) -> bool:
    for port in FALLBACK_PORTS:
        if stop.is_set():
            return False
        open_port, _banner = probe_port(ip, port, timeout, stop)
        if open_port:
            return True
    return False


def collect_evidence(
    ip: str,
    mac: str,
    ttl: int | None,
    timeout: float,
    stop: threading.Event,
    announcements: Announcement | None = None,
) -> Evidence:
    evidence = Evidence(ip=ip, ttl=ttl)
    pretty = normalize_mac(mac)
    if pretty:
        evidence.mac = pretty
        if is_locally_administered(pretty):
            evidence.locally_administered = True
        else:
            evidence.vendor = lookup_vendor(pretty)
    if announcements:
        _merge_announcement(evidence, announcements)
    if stop.is_set():
        return evidence

    open_ports: list[int] = []
    banners: dict[str, str] = {}
    port_timeout = min(max(timeout, 0.2), 0.45)

    def scan_one(port: int) -> None:
        if stop.is_set():
            return
        opened, banner = probe_port(ip, port, port_timeout, stop)
        if not opened:
            return
        open_ports.append(port)
        if banner:
            banners[str(port)] = banner

    _parallel(TCP_PORTS, scan_one, width=8, stop=stop)
    evidence.open_ports = sorted(set(open_ports))
    evidence.banners = banners

    extras: dict[str, object] = {}

    def run_netbios() -> None:
        extras["netbios"] = netbios_names(ip, min(timeout, 0.45), stop)

    def run_snmp() -> None:
        extras["snmp"] = snmp_sysdescr(ip, min(timeout, 0.4), stop)

    def run_ssdp() -> None:
        if evidence.ssdp_type or evidence.ssdp_model:
            return
        extras["ssdp"] = ssdp_unicast(ip, min(timeout, 0.4), stop)

    def run_mdns() -> None:
        if evidence.mdns_services:
            return
        extras["mdns"] = mdns_unicast(ip, min(timeout, 0.4), stop)

    _parallel((run_netbios, run_snmp, run_ssdp, run_mdns), lambda fn: fn(), width=4, stop=stop)

    netbios = extras.get("netbios") or []
    if isinstance(netbios, list):
        evidence.netbios_names = [name for name in netbios if name]
    snmp = extras.get("snmp") or ""
    if isinstance(snmp, str) and snmp:
        evidence.snmp_descr = snmp
    ssdp = extras.get("ssdp") or {}
    if isinstance(ssdp, dict):
        _apply_ssdp_dict(evidence, ssdp)
    mdns = extras.get("mdns") or {}
    if isinstance(mdns, dict):
        _merge_mdns(evidence, mdns)

    if evidence.ssdp_server.startswith("http"):
        description = fetch_text(evidence.ssdp_server, min(timeout, 0.8), stop)
        if description:
            parsed = parse_upnp_xml(description)
            evidence.ssdp_friendly = evidence.ssdp_friendly or parsed.get("friendly", "")
            evidence.ssdp_model = evidence.ssdp_model or parsed.get("model", "") or parsed.get("model_number", "")
            evidence.ssdp_manufacturer = evidence.ssdp_manufacturer or parsed.get("manufacturer", "")
            evidence.ssdp_type = evidence.ssdp_type or parsed.get("device_type", "")
            if parsed.get("model_description"):
                evidence.ssdp_description = parsed["model_description"]

    http_ports = [port for port in HTTP_PORTS if port in evidence.open_ports][:3]
    for port in http_ports:
        if stop.is_set():
            break
        info = fetch_http(ip, port, min(timeout, 0.8), stop)
        if not info.ok:
            continue
        if info.server:
            evidence.http_servers[port] = info.server[:120]
        if info.title:
            evidence.http_titles[port] = info.title[:120]
        if info.realm:
            evidence.http_realms[port] = info.realm[:160]
        if info.text:
            evidence.http_texts[port] = info.text[:800]
        if info.tls_text:
            evidence.tls_text = (evidence.tls_text + " " + info.tls_text).strip()[:400]

    evidence.names = _names_from(evidence)
    evidence.hostname = _best_hostname(evidence)
    return evidence


def probe_port(ip: str, port: int, timeout: float, stop: threading.Event) -> tuple[bool, str]:
    if stop.is_set():
        return False, ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
    except OSError:
        sock.close()
        return False, ""
    banner = ""
    try:
        if port in RTSP_PORTS:
            request = (
                f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
                "CSeq: 1\r\n"
                "User-Agent: LanDeviceProbe/1.0\r\n\r\n"
            )
            sock.sendall(request.encode("ascii"))
        if port in BANNER_PORTS or port in RTSP_PORTS:
            sock.settimeout(min(timeout, 0.4))
            data = sock.recv(512)
            banner = data.decode("utf-8", "replace").replace("\x00", "").strip()
    except OSError:
        banner = ""
    finally:
        sock.close()
    return True, banner[:300]


def netbios_names(ip: str, timeout: float, stop: threading.Event) -> list[str]:
    if stop.is_set():
        return []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_nbstat_request(), (ip, 137))
        data, _addr = sock.recvfrom(4096)
    except OSError:
        return []
    finally:
        sock.close()
    return parse_nbns(data)


def snmp_sysdescr(ip: str, timeout: float, stop: threading.Event) -> str:
    if stop.is_set():
        return ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_snmp_get_sysdescr(), (ip, 161))
        data, _addr = sock.recvfrom(1500)
    except OSError:
        return ""
    finally:
        sock.close()
    return parse_snmp_string(data)


def ssdp_unicast(ip: str, timeout: float, stop: threading.Event) -> dict[str, str]:
    if stop.is_set():
        return {}
    packets = _udp_query(SSDP_SEARCH, (ip, 1900), timeout, stop)
    for packet in packets:
        parsed = parse_ssdp(packet)
        if parsed.get("location") or parsed.get("st") or parsed.get("server"):
            return parsed
    return {}


def mdns_unicast(ip: str, timeout: float, stop: threading.Event) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {"services": [], "names": [], "hosts": []}
    if stop.is_set():
        return merged
    query = build_mdns_query("_services._dns-sd._udp.local")
    packets = _udp_query(query, (ip, 5353), timeout, stop)
    for packet in packets:
        parsed = parse_mdns(packet)
        for key in merged:
            for item in parsed.get(key, []):
                if item not in merged[key]:
                    merged[key].append(item)
    return merged


@dataclass
class HttpInfo:
    ok: bool = False
    server: str = ""
    title: str = ""
    realm: str = ""
    text: str = ""
    tls_text: str = ""


def fetch_http(ip: str, port: int, timeout: float, stop: threading.Event) -> HttpInfo:
    if stop.is_set():
        return HttpInfo()
    if port in TLS_FIRST:
        info = _http_exchange(ip, port, timeout, tls=True)
        if info.ok:
            return info
        return _http_exchange(ip, port, timeout, tls=False)
    info = _http_exchange(ip, port, timeout, tls=False)
    if info.ok or port not in {443, 8443, 5001, 32400}:
        return info
    return _http_exchange(ip, port, timeout, tls=True)


def fetch_text(url: str, timeout: float, stop: threading.Event) -> str:
    if stop.is_set() or not url.lower().startswith("http"):
        return ""
    tls = url.lower().startswith("https://")
    host, port, path = _split_url(url, tls)
    info = _http_exchange(host, port, timeout, tls=tls, path=path)
    return info.text


def _http_exchange(ip: str, port: int, timeout: float, tls: bool, path: str = "/") -> HttpInfo:
    connection = None
    try:
        if tls:
            context = ssl_context()
            connection = http.client.HTTPSConnection(ip, port, timeout=timeout, context=context)
        else:
            connection = http.client.HTTPConnection(ip, port, timeout=timeout)
        connection.request(
            "GET",
            path or "/",
            headers={
                "Host": ip,
                "User-Agent": "LanDeviceProbe/1.0",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        content_type = response.getheader("Content-Type") or ""
        raw = response.read(24000)
        text = decode_http_body(raw, content_type)
        info = HttpInfo(
            ok=True,
            server=(response.getheader("Server") or "")[:120],
            title=html_title(text),
            realm=(response.getheader("WWW-Authenticate") or "")[:160],
            text=visible_text(text),
        )
        sock = getattr(connection, "sock", None)
        if tls and sock is not None and hasattr(sock, "getpeercert"):
            try:
                info.tls_text = cert_strings(sock.getpeercert(True))
            except Exception:
                info.tls_text = ""
        return info
    except Exception:
        return HttpInfo()
    finally:
        if connection is not None:
            connection.close()


def ssl_context():
    import ssl

    context = ssl._create_unverified_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _split_url(url: str, tls: bool) -> tuple[str, int, str]:
    without = url.split("://", 1)[-1]
    hostport, _, path = without.partition("/")
    if hostport.startswith("["):
        host = hostport
        port = 443 if tls else 80
    elif ":" in hostport:
        host, port_text = hostport.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError:
            port = 443 if tls else 80
    else:
        host = hostport
        port = 443 if tls else 80
    return host, port, "/" + path


def build_mdns_query(name: str) -> bytes:
    question = _encode_dns_name(name) + b"\x00\x0c\x80\x01"
    return b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question


def _encode_dns_name(name: str) -> bytes:
    encoded = bytearray()
    for label in name.strip(".").split("."):
        raw = label.encode("utf-8")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    return bytes(encoded)


@dataclass
class Announcement:
    ssdp_server: str = ""
    ssdp_location: str = ""
    ssdp_st: str = ""
    mdns_services: list[str] = field(default_factory=list)
    mdns_names: list[str] = field(default_factory=list)
    mdns_hosts: list[str] = field(default_factory=list)
    wsd_types: str = ""
    wsd_scopes: str = ""
    onvif_hardware: str = ""
    onvif_name: str = ""


class AnnouncementHub:
    """在扫描期间听一次局域网里的 SSDP、mDNS 和 WS-Discovery 通告。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_ip: dict[str, Announcement] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sockets: list[socket.socket] = []

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="lan-announce", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.2)

    def get(self, ip: str) -> Announcement | None:
        with self._lock:
            item = self._by_ip.get(ip)
            if item is None:
                return None
            return Announcement(
                ssdp_server=item.ssdp_server,
                ssdp_location=item.ssdp_location,
                ssdp_st=item.ssdp_st,
                mdns_services=list(item.mdns_services),
                mdns_names=list(item.mdns_names),
                mdns_hosts=list(item.mdns_hosts),
                wsd_types=item.wsd_types,
                wsd_scopes=item.wsd_scopes,
                onvif_hardware=item.onvif_hardware,
                onvif_name=item.onvif_name,
            )

    def _run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            except OSError:
                pass
            sock.bind(("", 0))
            sock.setblocking(False)
        except OSError:
            sock.close()
            return
        self._sockets.append(sock)
        self._send_probes(sock)
        resent = False
        started = _now()
        while not self._stop.is_set():
            if not resent and _now() - started > 1.2:
                self._send_probes(sock)
                resent = True
            try:
                readable, _w, _x = select.select([sock], [], [], 0.3)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            try:
                data, addr = sock.recvfrom(8192)
            except OSError:
                continue
            if not addr:
                continue
            self._ingest(addr[0], data)

    def _send_probes(self, sock: socket.socket) -> None:
        targets = (
            (SSDP_SEARCH, ("239.255.255.250", 1900)),
            (WSD_PROBE, ("239.255.255.250", 3702)),
        )
        mdns = [(build_mdns_query(name), ("224.0.0.251", 5353)) for name in MDNS_QUERIES]
        for payload, target in (*targets, *mdns):
            try:
                sock.sendto(payload, target)
            except OSError:
                continue

    def _ingest(self, ip: str, data: bytes) -> None:
        if not ip or ip.startswith("127."):
            return
        with self._lock:
            item = self._by_ip.setdefault(ip, Announcement())
            head = data.lstrip()[:12].upper()
            if head.startswith(b"HTTP/") or head.startswith(b"NOTIFY"):
                parsed = parse_ssdp(data)
                item.ssdp_server = item.ssdp_server or parsed.get("server", "")
                item.ssdp_location = item.ssdp_location or parsed.get("location", "")
                item.ssdp_st = item.ssdp_st or parsed.get("st", "")
                return
            if b"<" in data[:200]:
                parsed_wsd = parse_wsd(data)
                if parsed_wsd.get("types") or parsed_wsd.get("hardware") or parsed_wsd.get("scopes"):
                    item.wsd_types = item.wsd_types or parsed_wsd.get("types", "")
                    item.wsd_scopes = item.wsd_scopes or parsed_wsd.get("scopes", "")
                    item.onvif_hardware = item.onvif_hardware or parsed_wsd.get("hardware", "")
                    item.onvif_name = item.onvif_name or parsed_wsd.get("name", "")
                    return
            parsed_mdns = parse_mdns(data)
            for service in parsed_mdns.get("services", []):
                if service not in item.mdns_services:
                    item.mdns_services.append(service)
            for name in parsed_mdns.get("names", []):
                if name not in item.mdns_names:
                    item.mdns_names.append(name)
            for host in parsed_mdns.get("hosts", []):
                if host not in item.mdns_hosts:
                    item.mdns_hosts.append(host)


def _merge_announcement(evidence: Evidence, item: Announcement) -> None:
    if item.ssdp_location:
        evidence.ssdp_server = item.ssdp_location
    if item.ssdp_server:
        evidence.ssdp_description = item.ssdp_server[:180]
    evidence.ssdp_st = item.ssdp_st
    _merge_mdns(evidence, {"services": item.mdns_services, "names": item.mdns_names, "hosts": item.mdns_hosts})
    evidence.wsd_types = item.wsd_types
    evidence.wsd_scopes = item.wsd_scopes
    evidence.onvif_hardware = item.onvif_hardware
    evidence.onvif_name = item.onvif_name


def _apply_ssdp_dict(evidence: Evidence, parsed: dict[str, str]) -> None:
    if parsed.get("location"):
        evidence.ssdp_server = parsed["location"]
    evidence.ssdp_st = parsed.get("st", "") or evidence.ssdp_st
    if parsed.get("server") and not evidence.ssdp_description:
        evidence.ssdp_description = parsed["server"][:180]


def _merge_mdns(evidence: Evidence, parsed: dict[str, list[str]]) -> None:
    for service in parsed.get("services", []):
        if service not in evidence.mdns_services:
            evidence.mdns_services.append(service)
    for name in parsed.get("names", []):
        if name not in evidence.mdns_names:
            evidence.mdns_names.append(name)
    for host in parsed.get("hosts", []):
        if host not in evidence.names:
            evidence.names.append(host)


def _names_from(evidence: Evidence) -> list[str]:
    names: list[str] = []
    for item in [*evidence.netbios_names, *evidence.names, *evidence.mdns_names]:
        if item and item not in names:
            names.append(item)
    return names


def _best_hostname(evidence: Evidence) -> str:
    for item in [*evidence.netbios_names, *evidence.mdns_names, *evidence.names]:
        if item:
            return item[:80]
    return ""


def _udp_query(payload: bytes, target: tuple[str, int], timeout: float, stop: threading.Event) -> list[bytes]:
    if stop.is_set():
        return []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    packets: list[bytes] = []
    try:
        sock.sendto(payload, target)
        deadline = _now() + timeout
        while _now() < deadline and not stop.is_set():
            try:
                data, _addr = sock.recvfrom(8192)
            except socket.timeout:
                break
            except OSError:
                break
            if data:
                packets.append(data)
            if len(packets) >= 4:
                break
    finally:
        sock.close()
    return packets


def _parallel(items, fn, width: int, stop: threading.Event) -> None:
    if stop.is_set():
        return
    queue: list = list(items)
    lock = threading.Lock()

    def worker() -> None:
        while not stop.is_set():
            with lock:
                if not queue:
                    return
                item = queue.pop()
            try:
                fn(item)
            except Exception:
                continue

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(width, len(queue)))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def _run(command: list[str], timeout: float) -> tuple[int, str]:
    kwargs: dict = {"capture_output": True, "timeout": timeout, "check": False}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        kwargs["startupinfo"] = startup
    completed = subprocess.run(command, **kwargs)
    text = _decode_output(completed.stdout or b"") + "\n" + _decode_output(completed.stderr or b"")
    return completed.returncode, text


def _decode_output(raw: bytes) -> str:
    if os.name == "nt":
        for encoding in ("gbk", "utf-8", "latin1"):
            try:
                return raw.decode(encoding)
            except UnicodeDecodeError:
                continue
    return raw.decode("utf-8", "replace")


def _now() -> float:
    import time

    return time.monotonic()
