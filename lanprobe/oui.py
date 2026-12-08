"""离线 MAC 厂商库。数据来自 Wireshark 发布的 IEEE OUI 快照。"""

from __future__ import annotations

import gzip
import re
import threading
from pathlib import Path
import sys


_USELESS = {
    "private",
    "ieee registration authority",
    "officially xerox, but 0:0:0:0:0:0 is more common",
}


def data_path(name: str) -> Path:
    local = Path(__file__).resolve().parent / "data" / name
    if local.exists():
        return local
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "lanprobe" / "data" / name
        if bundled.exists():
            return bundled
    raise FileNotFoundError(f"找不到厂商库文件 {name}")


class OuiDb:
    def __init__(self) -> None:
        # 前三字节 -> (掩码位数, 对齐到 48 位的前缀, 短名, 全名)
        self._by_prefix: dict[int, list[tuple[int, int, str, str]]] = {}

    def load_text(self, text: str) -> None:
        table: dict[int, list[tuple[int, int, str, str]]] = {}
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            cols = [part.strip() for part in line.split("\t")]
            if len(cols) < 2 or not cols[0]:
                continue
            parsed = _parse_prefix(cols[0])
            if parsed is None:
                continue
            bits, prefix48 = parsed
            short = cols[1]
            long_name = cols[2] if len(cols) > 2 and cols[2] else short
            if _is_useless(short, long_name):
                continue
            key = (prefix48 >> 24) & 0xFFFFFF
            table.setdefault(key, []).append((bits, prefix48, short, long_name))
        for entries in table.values():
            entries.sort(key=lambda item: item[0], reverse=True)
        self._by_prefix = table

    def lookup(self, mac: str) -> str:
        mac48 = _mac_int(mac)
        if mac48 is None:
            return ""
        entries = self._by_prefix.get((mac48 >> 24) & 0xFFFFFF, [])
        for bits, prefix48, _short, long_name in entries:
            shift = 48 - bits
            if (mac48 >> shift) == (prefix48 >> shift):
                return long_name
        return ""


def normalize_mac(mac: str) -> str:
    digits = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(digits) != 12:
        return ""
    pretty = ":".join(digits[i : i + 2] for i in range(0, 12, 2)).upper()
    if pretty in {"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}:
        return ""
    if int(digits[:2], 16) & 0x01:
        return ""
    return pretty


def is_locally_administered(mac: str) -> bool:
    pretty = normalize_mac(mac)
    if not pretty:
        return False
    return bool(int(pretty.split(":")[0], 16) & 0x02)


def _mac_int(mac: str) -> int | None:
    pretty = normalize_mac(mac)
    if not pretty:
        return None
    return int(pretty.replace(":", ""), 16)


def _parse_prefix(token: str) -> tuple[int, int] | None:
    bits = None
    body = token.strip()
    if "/" in body:
        body, bits_text = body.split("/", 1)
        try:
            bits = int(bits_text)
        except ValueError:
            return None
    hexdigits = re.sub(r"[^0-9a-fA-F]", "", body)
    if not hexdigits or len(hexdigits) > 12:
        return None
    width = len(hexdigits) * 4
    if bits is None:
        bits = width
    if bits < 24 or bits > 48 or bits > width:
        return None
    prefix48 = int(hexdigits, 16) << (48 - width)
    return bits, prefix48


def _is_useless(short: str, long_name: str) -> bool:
    blob = f"{short} {long_name}".strip().lower()
    return blob in _USELESS or short.strip().lower() == "private"


_db: OuiDb | None = None
_lock = threading.Lock()


def get_oui_db() -> OuiDb:
    global _db
    with _lock:
        if _db is None:
            db = OuiDb()
            with gzip.open(data_path("manuf.gz"), "rt", encoding="utf-8", errors="replace") as handle:
                db.load_text(handle.read())
            _db = db
        return _db


def lookup_vendor(mac: str) -> str:
    if not mac or is_locally_administered(mac):
        return ""
    return get_oui_db().lookup(mac)
