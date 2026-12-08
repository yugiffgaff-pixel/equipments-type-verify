from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Evidence:
    """一台在线主机收集到的指纹，供类型判断使用。"""

    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    names: list[str] = field(default_factory=list)
    netbios_names: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    http_servers: dict[int, str] = field(default_factory=dict)
    http_titles: dict[int, str] = field(default_factory=dict)
    http_realms: dict[int, str] = field(default_factory=dict)
    http_texts: dict[int, str] = field(default_factory=dict)
    banners: dict[str, str] = field(default_factory=dict)
    tls_text: str = ""
    ssdp_server: str = ""
    ssdp_st: str = ""
    ssdp_model: str = ""
    ssdp_friendly: str = ""
    ssdp_manufacturer: str = ""
    ssdp_type: str = ""
    ssdp_description: str = ""
    mdns_services: list[str] = field(default_factory=list)
    mdns_names: list[str] = field(default_factory=list)
    wsd_types: str = ""
    wsd_scopes: str = ""
    onvif_hardware: str = ""
    onvif_name: str = ""
    snmp_descr: str = ""
    ttl: int | None = None
    locally_administered: bool = False


@dataclass
class DeviceInfo:
    """呈现给用户的一行结果。置信度只表示对设备类型的把握。"""

    ip: str
    device_type: str
    model: str
    confidence: int
    observations: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    open_ports: list[int] = field(default_factory=list)

    def confidence_band(self) -> str:
        if self.confidence >= 75:
            return "高"
        if self.confidence >= 45:
            return "中"
        return "低"

    def confidence_tag(self) -> str:
        if self.confidence >= 75:
            return "high"
        if self.confidence >= 45:
            return "mid"
        return "low"
