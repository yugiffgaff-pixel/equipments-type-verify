"""协议响应的纯解析。网络收发放在 probe.py。"""

from __future__ import annotations

import re
import socket
import struct
from html import unescape
from xml.etree import ElementTree


def decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    seen = 0
    while seen < 20 and offset < len(data):
        seen += 1
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            continue
        if offset + 1 + length > len(data):
            break
        offset += 1
        labels.append(data[offset : offset + length].decode("utf-8", "replace"))
        offset += length
        if not jumped:
            end = offset
    return ".".join(labels), end


def parse_mdns(data: bytes) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {"services": [], "names": [], "hosts": []}
    if len(data) < 12:
        return result
    qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    offset = 12
    for _ in range(qd):
        _, offset = decode_dns_name(data, offset)
        offset += 4
        if offset > len(data):
            return result
    for _ in range(an + ns + ar):
        if offset + 12 > len(data):
            break
        name, offset = decode_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        offset += rdlen
        _collect_dns_name(result, name)
        if typ == 12 and rdata:
            target, _ = decode_dns_name(rdata, 0)
            _collect_dns_name(result, target)
        elif typ == 33 and len(rdata) >= 6:
            target, _ = decode_dns_name(rdata, 6)
            _collect_dns_name(result, target)
        elif typ == 16 and rdata:
            texts = _decode_txt(rdata)
            for text in texts:
                if text and text not in result["names"]:
                    result["names"].append(text)
    return result


def _decode_txt(rdata: bytes) -> list[str]:
    texts: list[str] = []
    index = 0
    while index < len(rdata):
        length = rdata[index]
        index += 1
        chunk = rdata[index : index + length]
        index += length
        if not chunk:
            continue
        texts.append(chunk.decode("utf-8", "replace"))
    return texts


def _collect_dns_name(result: dict[str, list[str]], name: str) -> None:
    if not name:
        return
    lowered = name.lower().rstrip(".")
    service = re.search(r"(_[a-z0-9-]+\._(?:tcp|udp))", lowered)
    if service:
        token = service.group(1)
        if token not in result["services"]:
            result["services"].append(token)
    instance = re.match(r"(.+?)\._[a-z0-9-]+\._(?:tcp|udp)\.local$", name, re.I)
    if instance:
        label = instance.group(1).replace("\\032", " ").strip(".")
        if label and not label.startswith("_") and label not in result["names"]:
            result["names"].append(label)
    if lowered.endswith(".local") and "._tcp" not in lowered and "._udp" not in lowered and not lowered.startswith("_"):
        host = name[:-6] if name.lower().endswith(".local") else name
        host = host.strip(".")
        if host and host not in result["hosts"]:
            result["hosts"].append(host)


def encode_netbios_name(raw16: bytes) -> bytes:
    encoded = bytearray([32])
    for byte in raw16:
        encoded.append((byte >> 4) + 0x41)
        encoded.append((byte & 0x0F) + 0x41)
    encoded.append(0)
    return bytes(encoded)


def build_nbstat_request(transaction: bytes | None = None) -> bytes:
    tid = transaction if transaction and len(transaction) == 2 else b"\x12\x34"
    header = tid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    name = encode_netbios_name(b"*" + b"\x00" * 15)
    return header + name + b"\x00\x21\x00\x01"


def parse_nbns(data: bytes) -> list[str]:
    if len(data) < 12:
        return []
    qd, an = struct.unpack(">HH", data[4:8])
    offset = 12
    for _ in range(qd):
        _, offset = decode_dns_name(data, offset)
        offset += 4
        if offset > len(data):
            return []
    names: list[str] = []
    for _ in range(max(an, 1 if an == 0 else an)):
        if an == 0:
            break
        if offset >= len(data):
            break
        _, offset = decode_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        offset += rdlen
        if typ != 0x21 or not rdata:
            continue
        count = rdata[0]
        cursor = 1
        for _index in range(count):
            if cursor + 18 > len(rdata):
                break
            raw = rdata[cursor : cursor + 15]
            suffix = rdata[cursor + 15]
            flags = struct.unpack(">H", rdata[cursor + 16 : cursor + 18])[0]
            cursor += 18
            if flags & 0x8000:
                continue
            if suffix not in (0x00, 0x20):
                continue
            name = _decode_netbios_label(raw)
            if name and name not in names:
                names.append(name)
    return names


def _decode_netbios_label(raw: bytes) -> str:
    for encoding in ("gbk", "utf-8", "latin1"):
        try:
            text = raw.decode(encoding).strip(" \x00")
        except UnicodeDecodeError:
            continue
        if text:
            return text
    return ""


def parse_ssdp(data: bytes) -> dict[str, str]:
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return {}
    stripped = text.lstrip()
    if not (stripped.startswith("HTTP/") or stripped.upper().startswith("NOTIFY")):
        return {}
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    notice_type = headers.get("st") or headers.get("nt") or ""
    return {
        "server": headers.get("server", ""),
        "location": headers.get("location", ""),
        "st": notice_type,
        "usn": headers.get("usn", ""),
    }


def parse_upnp_xml(text: str) -> dict[str, str]:
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return {}

    def first(tag: str) -> str:
        for element in root.iter():
            if element.tag.split("}")[-1].lower() == tag.lower() and element.text and element.text.strip():
                return element.text.strip()
        return ""

    return {
        "friendly": first("friendlyName"),
        "model": first("modelName"),
        "model_number": first("modelNumber"),
        "manufacturer": first("manufacturer"),
        "device_type": first("deviceType"),
        "model_description": first("modelDescription"),
    }


def parse_wsd(data: bytes) -> dict[str, str]:
    text = data.decode("utf-8", "replace")
    if "<" not in text:
        return {}
    types = " ".join(re.findall(r"<[^>]*Types[^>]*>(.*?)</", text, flags=re.I | re.S))
    scopes = " ".join(re.findall(r"<[^>]*Scopes[^>]*>(.*?)</", text, flags=re.I | re.S))
    hardware = " ".join(re.findall(r"onvif://www\.onvif\.org/hardware/([^\s<]+)", text, flags=re.I))
    name = " ".join(re.findall(r"onvif://www\.onvif\.org/name/([^\s<]+)", text, flags=re.I))
    from urllib.parse import unquote

    return {
        "types": re.sub(r"\s+", " ", types).strip(),
        "scopes": re.sub(r"\s+", " ", scopes).strip(),
        "hardware": unquote(hardware).replace("_", " ").strip(),
        "name": unquote(name).replace("_", " ").strip(),
        "text": text[:2000],
    }


def html_title(text: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.I | re.S)
    if not match:
        return ""
    title = re.sub(r"<[^>]+>", " ", match.group(1))
    title = unescape(title)
    title = re.sub(r"\s+", " ", title).strip()
    return title[:120]


def visible_text(text: str, limit: int = 800) -> str:
    stripped = re.sub(r"(?is)<script\b.*?>.*?</script>", " ", text)
    stripped = re.sub(r"(?is)<style\b.*?>.*?</style>", " ", stripped)
    stripped = re.sub(r"(?s)<[^>]+>", " ", stripped)
    stripped = unescape(stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip()
    return stripped[:limit]


def decode_http_body(raw: bytes, content_type: str) -> str:
    charset = ""
    match = re.search(r"charset=([A-Za-z0-9._-]+)", content_type or "", flags=re.I)
    if match:
        charset = match.group(1).strip("\"'")
    else:
        head = raw[:800].decode("latin1", "replace")
        meta = re.search(r"charset=([A-Za-z0-9._-]+)", head, flags=re.I)
        if meta:
            charset = meta.group(1).strip("\"'")
    for encoding in (charset, "utf-8", "gbk", "latin1"):
        if not encoding:
            continue
        try:
            return raw.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", "replace")


def _ber_len(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(content)) + content


def _ber_int(value: int) -> bytes:
    if value < 0:
        raise ValueError("只编码非负整数")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _ber_tlv(0x02, raw)


def _encode_oid(oid: str) -> bytes:
    parts = [int(piece) for piece in oid.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part < 128:
            body += bytes([part])
            continue
        chunks = [part & 0x7F]
        part >>= 7
        while part:
            chunks.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunks))
    return _ber_tlv(0x06, body)


def build_snmp_get_sysdescr(request_id: int = 1) -> bytes:
    varbind = _ber_tlv(0x30, _encode_oid("1.3.6.1.2.1.1.1.0") + _ber_tlv(0x05, b""))
    varbinds = _ber_tlv(0x30, varbind)
    pdu = _ber_tlv(0xA0, _ber_int(request_id) + _ber_int(0) + _ber_int(0) + varbinds)
    message = _ber_int(0) + _ber_tlv(0x04, b"public") + pdu
    return _ber_tlv(0x30, message)


def parse_snmp_string(data: bytes) -> str:
    found: list[str] = []

    def walk(buf: bytes) -> None:
        index = 0
        while index < len(buf):
            tag = buf[index]
            index += 1
            if index >= len(buf):
                return
            length = buf[index]
            index += 1
            if length & 0x80:
                count = length & 0x7F
                if count == 0 or index + count > len(buf):
                    return
                length = int.from_bytes(buf[index : index + count], "big")
                index += count
            if index + length > len(buf):
                return
            value = buf[index : index + length]
            index += length
            if tag == 0x04:
                text = _printable(value)
                if text and text.lower() != "public":
                    found.append(text)
            elif tag in (0x30, 0xA0, 0xA1, 0xA2, 0xA3):
                walk(value)

    try:
        walk(data)
    except Exception:
        return ""
    if not found:
        return ""
    found.sort(key=len, reverse=True)
    return found[0][:300]


def _printable(value: bytes) -> str:
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        text = value.decode("latin1", "replace")
    text = text.strip()
    if len(text) < 4:
        return ""
    good = sum(char.isprintable() or char in "\r\n\t" for char in text)
    if good / len(text) < 0.9:
        return ""
    return text


def parse_windows_arp(text: str) -> dict[str, str]:
    from lanprobe.oui import normalize_mac

    found: dict[str, str] = {}
    pattern = re.compile(
        r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+"
        r"(?P<mac>(?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2})"
        r"(?:\s+(?P<kind>\S+))?"
    )
    invalid = {"invalid", "无效", "incomplete"}
    for match in pattern.finditer(text):
        kind = (match.group("kind") or "").lower()
        if kind in invalid:
            continue
        mac = normalize_mac(match.group("mac"))
        ip = match.group("ip")
        if mac and _ipv4_ok(ip):
            found[ip] = mac
    return found


def parse_ip_neigh(text: str) -> dict[str, str]:
    from lanprobe.oui import normalize_mac

    found: dict[str, str] = {}
    pattern = re.compile(
        r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+dev\s+\S+\s+lladdr\s+"
        r"(?P<mac>\S+)\s+(?P<state>\S+)",
        re.I,
    )
    alive = {"REACHABLE", "DELAY", "PERMANENT"}
    for match in pattern.finditer(text):
        if match.group("state").upper() not in alive:
            continue
        mac = normalize_mac(match.group("mac"))
        if mac:
            found[match.group("ip")] = mac
    return found


def parse_proc_arp(text: str) -> dict[str, str]:
    from lanprobe.oui import normalize_mac

    found: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].lower() == "ip":
            continue
        ip, _hw, flags, mac = parts[0], parts[1], parts[2], parts[3]
        if flags.lower() in {"0x0", "0x00", "0x0000"}:
            continue
        pretty = normalize_mac(mac)
        if pretty and _ipv4_ok(ip):
            found[ip] = pretty
    return found


def _ipv4_ok(ip: str) -> bool:
    try:
        socket.inet_aton(ip)
    except OSError:
        return False
    return ip.count(".") == 3


def cert_strings(der: bytes | None) -> str:
    if not der:
        return ""
    found = re.findall(rb"[\x20-\x7e]{4,48}", der)
    texts: list[str] = []
    for raw in found:
        text = raw.decode("ascii", "ignore").strip()
        if text and text not in texts:
            texts.append(text)
    return " ".join(texts[:24])
