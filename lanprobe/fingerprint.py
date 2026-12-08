"""根据已收集的指纹判断设备类型、型号和置信度。

置信度只描述「设备类型」有多靠谱，不表示型号字符串一定精确。
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from lanprobe.models import DeviceInfo, Evidence

# 分数低于这个值时，宁可标成未知，也不给一个勉强的类型。
_MIN_SCORE = 22

_GENERIC_TYPES = {
    "苹果设备",
    "三星设备",
    "小米设备",
    "华为设备",
    "惠普设备",
    "华硕设备",
    "亚马逊设备",
    "谷歌设备",
    "思科网络设备",
    "电脑",
    "网络设备",
}


@dataclass(frozen=True)
class _VendorRule:
    keywords: tuple[str, ...]
    device_type: str
    points: float
    model: str
    reason: str


@dataclass(frozen=True)
class _TextRule:
    pattern: re.Pattern[str]
    device_type: str
    points: float
    model: str | None
    reason: str
    cap: float


_VENDOR_RULES: tuple[_VendorRule, ...] = (
    _VendorRule(("hikvision",), "网络摄像头", 40, "海康威视", "MAC 厂商是海康威视，常见于摄像机或录像机"),
    _VendorRule(("dahua",), "网络摄像头", 40, "大华", "MAC 厂商是大华，常见于摄像机或录像机"),
    _VendorRule(("uniview",), "网络摄像头", 36, "宇视", "MAC 厂商是宇视，常见于摄像机或录像机"),
    _VendorRule(("ezviz",), "网络摄像头", 38, "萤石", "MAC 厂商是萤石"),
    _VendorRule(("tp-link",), "路由器/网关", 30, "TP-Link", "MAC 厂商是 TP-Link，家用网络里多数是路由器"),
    _VendorRule(("tenda",), "路由器/网关", 28, "腾达", "MAC 厂商是腾达，家用网络里多数是路由器"),
    _VendorRule(("d-link",), "路由器/网关", 26, "D-Link", "MAC 厂商是 D-Link，多数是路由器，少数是摄像机"),
    _VendorRule(("netgear",), "路由器/网关", 26, "NETGEAR", "MAC 厂商是 NETGEAR，多数是路由器"),
    _VendorRule(("ubiquiti",), "无线接入点", 32, "Ubiquiti", "MAC 厂商是 Ubiquiti，常见于无线接入点或网关"),
    _VendorRule(("mikrotik",), "路由器/网关", 40, "MikroTik", "MAC 厂商是 MikroTik"),
    _VendorRule(("synology",), "网络存储", 48, "群晖 NAS", "MAC 厂商是群晖"),
    _VendorRule(("qnap",), "网络存储", 46, "威联通 NAS", "MAC 厂商是威联通"),
    _VendorRule(("espressif",), "物联网设备", 40, "乐鑫 ESP 模组", "MAC 厂商是乐鑫，常见于 ESP8266/ESP32 模组"),
    _VendorRule(("raspberry pi",), "Linux 主机", 36, "树莓派", "MAC 厂商是树莓派"),
    _VendorRule(("sonos",), "智能音箱", 52, "Sonos", "MAC 厂商是 Sonos"),
    _VendorRule(("seiko epson",), "网络打印机", 34, "爱普生", "MAC 厂商是爱普生"),
    _VendorRule(("canon",), "网络打印机", 32, "佳能", "MAC 厂商是佳能，多数是打印机或扫描仪"),
    _VendorRule(("brother",), "网络打印机", 30, "兄弟", "MAC 厂商是兄弟，多数是打印机"),
    _VendorRule(("apple",), "苹果设备", 30, "苹果设备", "MAC 厂商是苹果，可能是 Mac、iPhone、iPad 或 Apple TV"),
    _VendorRule(("samsung",), "三星设备", 22, "三星设备", "MAC 厂商是三星，手机、电视和其他家电都会用"),
    _VendorRule(("xiaomi",), "小米设备", 26, "小米设备", "MAC 厂商是小米，手机、路由和智能家居都会用"),
    _VendorRule(("huawei",), "华为设备", 24, "华为设备", "MAC 厂商是华为，手机、路由和 AP 都会用"),
    _VendorRule(("honor",), "手机/平板", 28, "荣耀", "MAC 厂商是荣耀，多数是手机"),
    _VendorRule(("oppo",), "手机/平板", 28, "OPPO", "MAC 厂商是 OPPO"),
    _VendorRule(("vivo",), "手机/平板", 28, "vivo", "MAC 厂商是 vivo"),
    _VendorRule(("oneplus",), "手机/平板", 28, "一加", "MAC 厂商是一加"),
    _VendorRule(("meizu",), "手机/平板", 26, "魅族", "MAC 厂商是魅族"),
    _VendorRule(("hewlett packard", "hp inc"), "惠普设备", 20, "惠普设备", "MAC 厂商是惠普，电脑和打印机都会用"),
    _VendorRule(("asustek",), "华硕设备", 22, "华硕设备", "MAC 厂商是华硕，电脑和路由器都会用"),
    _VendorRule(("dell",), "电脑", 24, "戴尔电脑", "MAC 厂商是戴尔，多数是电脑"),
    _VendorRule(("lenovo",), "电脑", 24, "联想电脑", "MAC 厂商是联想，多数是电脑"),
    _VendorRule(("cisco",), "思科网络设备", 28, "思科", "MAC 厂商是思科"),
    _VendorRule(("amazon technologies",), "亚马逊设备", 24, "亚马逊设备", "MAC 厂商是亚马逊，音箱、电视盒子和 Kindle 都会用"),
    _VendorRule(("google",), "谷歌设备", 22, "谷歌设备", "MAC 厂商是谷歌"),
    _VendorRule(("hisense",), "智能电视", 26, "海信", "MAC 厂商是海信，多数是电视"),
    _VendorRule(("skyworth",), "智能电视", 26, "创维", "MAC 厂商是创维，多数是电视"),
)


_PORT_RULES: tuple[tuple[int, str, float, str, str], ...] = (
    (9100, "网络打印机", 56, "", "开放 9100 端口，这是打印机常用的直连端口"),
    (515, "网络打印机", 40, "", "开放 515 端口（LPD 打印服务）"),
    (631, "网络打印机", 24, "", "开放 631 端口（IPP 打印服务）"),
    (554, "网络摄像头", 36, "", "开放 554 端口（RTSP 视频流）"),
    (8554, "网络摄像头", 30, "", "开放 8554 端口（RTSP 视频流）"),
    (37777, "网络摄像头", 48, "大华", "开放 37777 端口，大华设备常用"),
    (34567, "网络摄像头", 36, "", "开放 34567 端口，部分监控设备常用"),
    (3389, "Windows 电脑", 40, "", "开放 3389 端口（远程桌面）"),
    (445, "Windows 电脑", 30, "", "开放 445 端口（SMB 文件共享）"),
    (139, "Windows 电脑", 16, "", "开放 139 端口（NetBIOS）"),
    (135, "Windows 电脑", 14, "", "开放 135 端口（Windows RPC）"),
    (62078, "手机/平板", 58, "iPhone/iPad", "开放 62078 端口，这是苹果手机和平板的锁定服务"),
    (548, "Mac 电脑", 36, "Mac", "开放 548 端口（苹果文件共享 AFP）"),
    (8291, "路由器/网关", 48, "MikroTik", "开放 8291 端口（MikroTik Winbox）"),
    (8728, "路由器/网关", 42, "MikroTik", "开放 8728 端口（MikroTik API）"),
    (1883, "物联网设备", 28, "", "开放 1883 端口（MQTT）"),
    (22, "Linux 主机", 12, "", "开放 22 端口（SSH）"),
    (5900, "电脑", 12, "", "开放 5900 端口（VNC）"),
)


_SERVICE_RULES: tuple[tuple[str, str, float, str, str], ...] = (
    ("_googlecast._tcp", "智能电视", 52, "Chromecast", "mDNS 宣布了 Chromecast 服务"),
    ("_androidtvremote", "智能电视", 48, "Android TV", "mDNS 宣布了 Android TV 遥控服务"),
    ("_apple-mobdev", "手机/平板", 56, "iPhone/iPad", "mDNS 宣布了苹果移动设备服务"),
    ("_ipp._tcp", "网络打印机", 46, "", "mDNS 宣布了 IPP 打印服务"),
    ("_ipps._tcp", "网络打印机", 46, "", "mDNS 宣布了 IPPS 打印服务"),
    ("_printer._tcp", "网络打印机", 40, "", "mDNS 宣布了打印服务"),
    ("_pdl-datastream._tcp", "网络打印机", 40, "", "mDNS 宣布了打印机数据流服务"),
    ("_hap._tcp", "物联网设备", 42, "HomeKit 设备", "mDNS 宣布了 HomeKit 服务"),
    ("_homekit._tcp", "物联网设备", 42, "HomeKit 设备", "mDNS 宣布了 HomeKit 服务"),
    ("_miio._tcp", "物联网设备", 44, "米家设备", "mDNS 宣布了米家协议"),
    ("_sonos._tcp", "智能音箱", 58, "Sonos", "mDNS 宣布了 Sonos 服务"),
    ("_amzn-wplay._tcp", "智能音箱", 36, "Amazon Echo", "mDNS 宣布了亚马逊播放服务"),
    ("_afpovertcp._tcp", "Mac 电脑", 36, "Mac", "mDNS 宣布了 AFP 文件共享"),
    ("_airplay._tcp", "苹果设备", 24, "", "mDNS 宣布了 AirPlay"),
    ("_raop._tcp", "苹果设备", 18, "", "mDNS 宣布了 AirPlay 音频"),
    ("_companion-link._tcp", "苹果设备", 20, "", "mDNS 宣布了苹果设备配对服务"),
    ("_smb._tcp", "电脑", 10, "", "mDNS 宣布了 SMB 服务"),
    ("_workstation._tcp", "电脑", 12, "", "mDNS 宣布了工作站服务"),
)


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


_TEXT_RULES: tuple[_TextRule, ...] = (
    _TextRule(_compile(r"\bDS-2[A-Z0-9-]{4,}\b"), "网络摄像头", 72, None, "识别到海康型号 {model}", 80),
    _TextRule(_compile(r"\bIPC-[A-Z0-9-]{4,}\b"), "网络摄像头", 64, None, "识别到监控型号 {model}", 74),
    _TextRule(_compile(r"hikvision|dnvrs-webs|app-webs"), "网络摄像头", 60, "海康威视", "服务信息指向海康威视", 70),
    _TextRule(_compile(r"\bdahua\b|lechange"), "网络摄像头", 56, "大华", "服务信息指向大华", 66),
    _TextRule(_compile(r"synology|diskstation"), "网络存储", 70, "群晖 NAS", "服务信息指向群晖 NAS", 80),
    _TextRule(_compile(r"\bqnap\b"), "网络存储", 66, "威联通 NAS", "服务信息指向威联通 NAS", 76),
    _TextRule(_compile(r"routeros|\brossh\b|mikrotik"), "路由器/网关", 68, "MikroTik", "服务信息指向 MikroTik RouterOS", 78),
    _TextRule(_compile(r"openwrt|\bluci\b"), "路由器/网关", 56, "OpenWrt", "服务信息指向 OpenWrt", 66),
    _TextRule(_compile(r"\bunifi\b"), "无线接入点", 52, "Ubiquiti UniFi", "服务信息指向 UniFi", 64),
    _TextRule(
        _compile(r"\bArcher(?:[\s-]?[A-Z]{0,3})?\s*\d{2,5}[A-Z0-9-]{0,6}\b"),
        "路由器/网关",
        54,
        None,
        "识别到 TP-Link 型号 {model}",
        64,
    ),
    _TextRule(_compile(r"tp-link|tplink"), "路由器/网关", 46, "TP-Link", "服务信息指向 TP-Link", 56),
    _TextRule(_compile(r"miwifi|xiaomi router|redmi router"), "路由器/网关", 50, "小米路由器", "名称指向小米路由器", 60),
    _TextRule(
        _compile(r"\b(?:HP\s+)?(?:Color\s+)?LaserJet(?:\s+[A-Z0-9][\w-]*){0,4}"),
        "网络打印机",
        64,
        None,
        "识别到打印机型号 {model}",
        74,
    ),
    _TextRule(
        _compile(r"\b(?:HP\s+)?(?:OfficeJet|DeskJet)(?:\s+[A-Z0-9][\w-]*){0,4}"),
        "网络打印机",
        60,
        None,
        "识别到打印机型号 {model}",
        70,
    ),
    _TextRule(_compile(r"canon\s+(?:lbp|mf|imagerunner|pixma)"), "网络打印机", 56, None, "识别到佳能打印机 {model}", 66),
    _TextRule(_compile(r"\bcups\b"), "网络打印机", 34, "CUPS 打印服务", "服务信息指向 CUPS 打印", 40),
    _TextRule(_compile(r"microsoft-iis|microsoft-httpapi"), "Windows 电脑", 36, "", "HTTP 服务是微软 IIS", 42),
    _TextRule(_compile(r"\buhttpd\b"), "路由器/网关", 24, "嵌入式路由", "HTTP 服务是 uhttpd，常见于 OpenWrt 路由", 30),
    _TextRule(_compile(r"\bnginx\b"), "Linux 主机", 14, "", "HTTP 服务是 nginx", 14),
    _TextRule(_compile(r"\bapache\b"), "Linux 主机", 12, "", "HTTP 服务是 Apache", 12),
    _TextRule(_compile(r"\bdropbear\b"), "网络设备", 18, "", "SSH 服务是 Dropbear，常见于路由器和摄像机", 18),
)


_NAME_RULES: tuple[_TextRule, ...] = (
    _TextRule(_compile(r"iphone|ipad|ipod"), "手机/平板", 48, "iPhone/iPad", "主机名像苹果手机或平板：{model}", 56),
    _TextRule(_compile(r"macbook|imac|macmini|mac-mini"), "Mac 电脑", 46, None, "主机名像 Mac：{model}", 56),
    _TextRule(
        _compile(r"android|galaxy|pixel[\s-]|redmi|oneplus|oppo|vivo[\s-]|huawei[\s-]"),
        "手机/平板",
        36,
        None,
        "主机名像安卓手机：{model}",
        44,
    ),
    _TextRule(_compile(r"^desktop-[a-z0-9-]+$"), "Windows 电脑", 30, "", "NetBIOS/主机名是 Windows 默认的 DESKTOP- 形式", 36),
    _TextRule(_compile(r"^laptop-[a-z0-9-]+$"), "Windows 电脑", 30, "", "主机名是 Windows 默认的 LAPTOP- 形式", 36),
    _TextRule(_compile(r"diskstation|synology|qnap|readynas"), "网络存储", 44, None, "主机名指向网络存储：{model}", 52),
    _TextRule(_compile(r"printer|print-server|laserjet"), "网络打印机", 28, None, "主机名像打印机：{model}", 36),
    _TextRule(_compile(r"\bcam\b|ipc-|nvr|dvr|hik-"), "网络摄像头", 26, None, "主机名像摄像机或录像机：{model}", 34),
    _TextRule(_compile(r"android-tv|bravia|chromecast|mi-box|mibox"), "智能电视", 36, None, "主机名像电视或投屏设备：{model}", 44),
    _TextRule(_compile(r"miwifi"), "路由器/网关", 40, "小米路由器", "主机名指向小米路由器", 48),
)


class _Board:
    def __init__(self) -> None:
        self.scores: dict[str, float] = defaultdict(float)
        self.models: list[tuple[str, str, float]] = []
        self.reasons: list[str] = []
        self._seen: set[str] = set()
        self._caps: dict[str, float] = defaultdict(float)

    def add(
        self,
        device_type: str,
        points: float,
        reason: str,
        model: str = "",
        cap_key: str = "",
        cap: float | None = None,
    ) -> None:
        if points <= 0 or not device_type:
            return
        give = points
        if cap_key and cap is not None:
            room = cap - self._caps[cap_key]
            give = min(points, max(0.0, room))
            if give <= 0:
                return
            self._caps[cap_key] += give
        self.scores[device_type] += give
        clean_model = _usable_model(model)
        if clean_model:
            self.models.append((device_type, clean_model, give))
        if reason and reason not in self._seen:
            self._seen.add(reason)
            self.reasons.append(reason)


def judge(evidence: Evidence) -> DeviceInfo:
    board = _Board()
    _score(board, evidence)
    return _finish(board, evidence)


def _score(board: _Board, evidence: Evidence) -> None:
    if evidence.vendor and not evidence.locally_administered:
        _apply_vendor(board, evidence.vendor)
    for port, device_type, points, model, reason in _PORT_RULES:
        if port in evidence.open_ports:
            board.add(device_type, points, reason, model, cap_key=f"port:{port}", cap=points)
    for service, device_type, points, model, reason in _SERVICE_RULES:
        if any(service in item.lower() for item in evidence.mdns_services):
            board.add(device_type, points, reason, model, cap_key=f"mdns:{service}", cap=points)
    _apply_ssdp(board, evidence)
    _apply_wsd(board, evidence)
    signal = _signal_text(evidence)
    _apply_text_rules(board, signal, _TEXT_RULES)
    for name in _candidate_names(evidence):
        _apply_text_rules(board, name, _NAME_RULES)
    banner = "\n".join(evidence.banners.values())
    if banner:
        _apply_text_rules(board, banner, _TEXT_RULES)
    if evidence.netbios_names:
        shown = "、".join(evidence.netbios_names[:3])
        board.add("Windows 电脑", 24, f"响应了 NetBIOS 名称查询：{shown}", cap_key="netbios", cap=24)


def _apply_vendor(board: _Board, vendor: str) -> None:
    for rule in _VENDOR_RULES:
        if any(_has_keyword(vendor, keyword) for keyword in rule.keywords):
            board.add(
                rule.device_type,
                rule.points,
                rule.reason,
                rule.model,
                cap_key=f"vendor:{rule.keywords[0]}",
                cap=rule.points,
            )
            return


def _apply_ssdp(board: _Board, evidence: Evidence) -> None:
    device_type = (evidence.ssdp_type or "") + " " + (evidence.ssdp_st or "")
    lowered = device_type.lower()
    model = _join_brand(evidence.ssdp_manufacturer, evidence.ssdp_model or evidence.ssdp_friendly)
    if any(token in lowered for token in ("internetgatewaydevice", "wandevice", "wanconnectiondevice")):
        board.add("路由器/网关", 62, "UPnP 设备类型是互联网网关", model, cap_key="ssdp-gw", cap=70)
    if "printer" in lowered:
        board.add("网络打印机", 64, "UPnP 设备类型是打印机", model, cap_key="ssdp-printer", cap=70)
    if any(token in lowered for token in ("digitalsecuritycamera", "networkcamera", ":camera:")):
        board.add("网络摄像头", 64, "UPnP 设备类型是网络摄像机", model, cap_key="ssdp-cam", cap=70)
    if "zoneplayer" in lowered or "sonos" in lowered:
        board.add("智能音箱", 60, "UPnP 设备类型是 Sonos 播放器", model or "Sonos", cap_key="ssdp-sonos", cap=70)
    if "mediaserver" in lowered:
        board.add("网络存储", 22, "UPnP 宣布了媒体服务器", model, cap_key="ssdp-media", cap=22)
    if "mediarenderer" in lowered:
        board.add("智能电视", 24, "UPnP 宣布了媒体渲染器，常见于电视或音箱", model, cap_key="ssdp-render", cap=24)
    if evidence.ssdp_model and not model:
        model = evidence.ssdp_model
    if evidence.ssdp_description and model:
        board.add("网络设备", 8, f"UPnP 报告的型号是 {model}", model, cap_key="ssdp-model-note", cap=8)


def _apply_wsd(board: _Board, evidence: Evidence) -> None:
    blob = " ".join((evidence.wsd_types, evidence.wsd_scopes, evidence.onvif_hardware, evidence.onvif_name)).lower()
    if not blob.strip():
        return
    hardware = evidence.onvif_hardware or evidence.onvif_name
    if "networkvideotransmitter" in blob or evidence.onvif_hardware:
        board.add("网络摄像头", 60, "WS-Discovery/ONVIF 表明这是网络摄像机", hardware, cap_key="onvif", cap=70)
    if re.search(r"\bcomputer\b", blob):
        board.add("Windows 电脑", 38, "WS-Discovery 把这台设备标成计算机", cap_key="wsd-pc", cap=38)
    if "printer" in blob and "networkvideotransmitter" not in blob:
        board.add("网络打印机", 48, "WS-Discovery 把这台设备标成打印机", hardware, cap_key="wsd-printer", cap=48)


def _apply_text_rules(board: _Board, text: str, rules: tuple[_TextRule, ...]) -> None:
    if not text:
        return
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for rule in rules:
        best_model = ""
        best_raw = ""
        best_rank = (-1, -1)
        for line in lines:
            match = rule.pattern.search(line)
            if not match:
                continue
            raw = match.group(0)
            model = rule.model if rule.model is not None else raw
            model = _usable_model(model or "")
            rank = (len(model), len(raw))
            if rank > best_rank:
                best_rank = rank
                best_model = model
                best_raw = raw
        if not best_raw:
            continue
        reason = rule.reason.format(model=best_model or best_raw[:48])
        board.add(
            rule.device_type,
            rule.points,
            reason,
            best_model,
            cap_key=rule.pattern.pattern,
            cap=rule.cap,
        )


def _finish(board: _Board, evidence: Evidence) -> DeviceInfo:
    observations = _observations(evidence)
    if not board.scores or max(board.scores.values()) < _MIN_SCORE:
        reasons = list(board.reasons)
        reasons.append("现有指纹不足以可靠判断设备类型。")
        return DeviceInfo(
            ip=evidence.ip,
            device_type="未知设备",
            model="未知",
            confidence=_unknown_confidence(evidence),
            observations=observations,
            reasons=reasons,
            mac=evidence.mac,
            vendor=evidence.vendor,
            hostname=evidence.hostname,
            open_ports=list(evidence.open_ports),
        )

    ranked = sorted(
        board.scores.items(),
        key=lambda item: (item[1], 0 if item[0] in _GENERIC_TYPES else 1),
        reverse=True,
    )
    best_type, best = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0.0
    model = _pick_model(board, best_type)
    confidence = _confidence(best, second)
    return DeviceInfo(
        ip=evidence.ip,
        device_type=best_type,
        model=model,
        confidence=confidence,
        observations=observations,
        reasons=list(board.reasons),
        mac=evidence.mac,
        vendor=evidence.vendor,
        hostname=evidence.hostname,
        open_ports=list(evidence.open_ports),
    )


def _confidence(best: float, second: float) -> int:
    gap = max(0.0, best - second)
    if second == 0 and best < 42:
        gap_bonus = min(gap, 12) * 0.25
    else:
        gap_bonus = min(gap, 36) * 0.40
    value = 30 + best * 0.55 + gap_bonus
    confidence = int(round(min(96, max(24, value))))
    if gap < 6:
        confidence = min(confidence, 62)
    if gap < 3:
        confidence = min(confidence, 50)
    return confidence


def _unknown_confidence(evidence: Evidence) -> int:
    if evidence.vendor and not evidence.locally_administered:
        return 30
    if evidence.open_ports or evidence.names or evidence.mac:
        return 22
    return 16


def _pick_model(board: _Board, device_type: str) -> str:
    typed = [item for item in board.models if item[0] == device_type and item[1]]
    pool = typed or [item for item in board.models if item[1]]
    if not pool:
        return "未知"
    pool.sort(key=lambda item: (item[2], len(item[1])), reverse=True)
    return pool[0][1]


def _observations(evidence: Evidence) -> list[str]:
    rows: list[str] = []
    if evidence.mac:
        extra = []
        if evidence.vendor:
            extra.append(f"厂商 {evidence.vendor}")
        if evidence.locally_administered:
            extra.append("这是本地随机 MAC，不能拿来查厂商")
        suffix = f"（{'，'.join(extra)}）" if extra else ""
        rows.append(f"MAC {evidence.mac}{suffix}")
    if evidence.hostname:
        rows.append(f"主机名 {evidence.hostname}")
    elif evidence.netbios_names:
        rows.append("NetBIOS 名称 " + "、".join(evidence.netbios_names[:4]))
    if evidence.open_ports:
        rows.append("开放端口 " + ", ".join(str(port) for port in evidence.open_ports))
    if evidence.http_servers or evidence.http_titles:
        bits = []
        ports = sorted(set(evidence.http_servers) | set(evidence.http_titles))
        for port in ports:
            server = evidence.http_servers.get(port, "")
            title = evidence.http_titles.get(port, "")
            piece = f"{port}"
            if server:
                piece += f" {server}"
            if title:
                piece += f" / {title}"
            bits.append(piece.strip())
        rows.append("HTTP " + "；".join(bits)[:220])
    if evidence.banners:
        preview = "；".join(f"{key} {value}" for key, value in evidence.banners.items())
        rows.append("服务横幅 " + preview[:180])
    if evidence.snmp_descr:
        rows.append("SNMP 描述 " + evidence.snmp_descr[:180])
    upnp = " ".join(
        part
        for part in (evidence.ssdp_manufacturer, evidence.ssdp_model, evidence.ssdp_friendly, evidence.ssdp_type)
        if part
    )
    if upnp:
        rows.append("UPnP " + upnp[:180])
    if evidence.mdns_services:
        rows.append("mDNS " + ", ".join(evidence.mdns_services[:8]))
    if evidence.onvif_hardware or evidence.onvif_name:
        rows.append("ONVIF " + " ".join(part for part in (evidence.onvif_name, evidence.onvif_hardware) if part)[:160])
    if evidence.ttl:
        rows.append(f"Ping TTL {evidence.ttl}")
    return rows


def _signal_text(evidence: Evidence) -> str:
    parts = [
        evidence.ssdp_server,
        evidence.ssdp_st,
        evidence.ssdp_model,
        evidence.ssdp_friendly,
        evidence.ssdp_manufacturer,
        evidence.ssdp_type,
        evidence.ssdp_description,
        evidence.snmp_descr,
        evidence.tls_text,
        evidence.wsd_types,
        evidence.onvif_hardware,
        evidence.onvif_name,
    ]
    parts.extend(evidence.http_titles.values())
    parts.extend(evidence.http_servers.values())
    parts.extend(evidence.http_realms.values())
    parts.extend(evidence.http_texts.values())
    parts.extend(evidence.mdns_names)
    return "\n".join(part for part in parts if part)


def _candidate_names(evidence: Evidence) -> list[str]:
    names: list[str] = []
    for item in [evidence.hostname, *evidence.names, *evidence.netbios_names, *evidence.mdns_names, *evidence.mdns_services]:
        text = (item or "").strip()
        if text and text not in names:
            names.append(text)
    return names


def _has_keyword(text: str, keyword: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(keyword.lower())}(?![a-z0-9])", text.lower()) is not None


def _usable_model(text: str) -> str:
    clean = re.sub(r"\s+", " ", text or "").strip(" \t\r\n-_|")
    if len(clean) < 2 or len(clean) > 48:
        return ""
    return clean


def _join_brand(manufacturer: str, model: str) -> str:
    manufacturer = _usable_model(manufacturer)
    model = _usable_model(model)
    if model and manufacturer and manufacturer.lower() not in model.lower():
        joined = f"{manufacturer} {model}"
        return joined if len(joined) <= 48 else model
    return model or manufacturer


def sample_evidence() -> list[Evidence]:
    """给界面预览用的虚构指纹，不会访问网络。"""
    return [
        Evidence(
            ip="192.168.1.1",
            mac="50:3E:AA:10:20:30",
            vendor="TP-Link Systems Inc.",
            hostname="Archer-AX55",
            open_ports=[80, 443],
            http_titles={80: "Archer AX55"},
            http_servers={80: "TP-LINK Router"},
            ssdp_manufacturer="TP-Link",
            ssdp_model="Archer AX55",
            ssdp_friendly="Archer AX55",
            ssdp_type="urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        ),
        Evidence(
            ip="192.168.1.20",
            mac="D4:BE:D9:11:22:33",
            vendor="Dell Inc.",
            hostname="DESKTOP-7K2M1Q",
            netbios_names=["DESKTOP-7K2M1Q"],
            names=["DESKTOP-7K2M1Q"],
            open_ports=[135, 139, 445, 3389],
            ttl=128,
        ),
        Evidence(
            ip="192.168.1.30",
            mac="3C:2A:F4:44:55:66",
            vendor="HP Inc.",
            hostname="HP-LaserJet",
            open_ports=[80, 443, 631, 9100],
            http_titles={80: "HP LaserJet MFP M428fdw"},
            http_servers={80: "HP HTTP Server"},
            mdns_services=["_ipp._tcp", "_pdl-datastream._tcp"],
        ),
        Evidence(
            ip="192.168.1.40",
            mac="54:C4:15:10:00:01",
            vendor="Hangzhou Hikvision Digital Technology Co.,Ltd.",
            open_ports=[80, 554, 8000],
            http_servers={80: "DNVRS-Webs"},
            http_titles={80: "DS-2CD2143G2-I"},
            onvif_hardware="DS-2CD2143G2-I",
            onvif_name="Hikvision",
            wsd_types="dn:NetworkVideoTransmitter",
        ),
        Evidence(
            ip="192.168.1.50",
            mac="A4:83:E7:66:77:88",
            vendor="Apple, Inc.",
            hostname="iPhone",
            names=["iPhone"],
            open_ports=[62078],
            mdns_services=["_apple-mobdev2._tcp"],
        ),
        Evidence(
            ip="192.168.1.60",
            mac="00:11:32:12:34:56",
            vendor="Synology Incorporated",
            hostname="DiskStation",
            open_ports=[22, 80, 443, 445, 5000, 5001],
            http_titles={5000: "Synology DiskStation"},
            http_servers={5000: "nginx"},
        ),
        Evidence(
            ip="192.168.1.70",
            mac="02:00:00:00:00:11",
            locally_administered=True,
        ),
    ]
