"""按用户给出的地址列表发现在线设备，并整理成表格行。"""

from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass, field

from lanprobe.fingerprint import judge
from lanprobe.models import DeviceInfo
from lanprobe.netrange import on_link
from lanprobe.probe import AnnouncementHub, collect_evidence, ping_host, read_arp_table, tcp_alive


@dataclass
class ScanOptions:
    hosts: list[str]
    timeout_ms: int = 500
    workers: int = 40
    tcp_fallback: bool = True
    networks: list[ipaddress.IPv4Network] = field(default_factory=list)


def scan(options: ScanOptions, emit, stop: threading.Event) -> None:
    try:
        _scan(options, emit, stop)
    except Exception as exc:
        emit({"kind": "error", "message": f"扫描中断：{exc}"})
        emit({"kind": "finished", "stopped": True, "found": 0, "errors": 1})


def _scan(options: ScanOptions, emit, stop: threading.Event) -> None:
    hosts = list(options.hosts)
    total = len(hosts)
    emit({"kind": "status", "text": f"开始扫描 {total} 个地址"})
    emit({"kind": "progress", "phase": "发现在线主机", "done": 0, "total": total, "alive": 0})

    hub = AnnouncementHub()
    hub.start()
    found: list[DeviceInfo] = []
    errors = 0
    try:
        alive, ttl_by_ip = _discover(options, emit, stop, total)
        if stop.is_set():
            emit({"kind": "finished", "stopped": True, "found": 0, "errors": 0})
            return
        arp = read_arp_table()
        confirmed = []
        for ip in hosts:
            link = on_link(ip, options.networks) if options.networks else False
            if ip in alive or (link and ip in arp):
                confirmed.append(ip)
        off_link_unknown = []
        if options.tcp_fallback:
            for ip in hosts:
                if ip in confirmed or stop.is_set():
                    continue
                link = on_link(ip, options.networks) if options.networks else False
                # 同一网段以 ARP 为准。跨网段，或本机网段没识别出来时，再用常用端口确认。
                if not link or not options.networks:
                    off_link_unknown.append(ip)
        if off_link_unknown and not stop.is_set():
            emit(
                {
                    "kind": "status",
                    "text": f"有 {len(off_link_unknown)} 个地址没有 Ping 通，正在用常用端口确认",
                }
            )
            extra = _tcp_discover(off_link_unknown, options, stop)
            for ip in extra:
                if ip not in confirmed:
                    confirmed.append(ip)

        confirmed = sorted(confirmed, key=_ip_key)
        emit(
            {
                "kind": "status",
                "text": f"发现 {len(confirmed)} 台在线设备，正在判断类型",
            }
        )
        emit(
            {
                "kind": "progress",
                "phase": "识别设备类型",
                "done": 0,
                "total": max(len(confirmed), 1),
                "alive": len(confirmed),
            }
        )
        if not confirmed:
            emit({"kind": "finished", "stopped": False, "found": 0, "errors": 0})
            return

        done = 0
        lock = threading.Lock()

        def identify(ip: str) -> None:
            nonlocal done, errors
            if stop.is_set():
                return
            try:
                evidence = collect_evidence(
                    ip,
                    arp.get(ip, ""),
                    ttl_by_ip.get(ip),
                    max(options.timeout_ms, 200) / 1000,
                    stop,
                    hub.get(ip),
                )
                info = judge(evidence)
            except Exception:
                with lock:
                    errors += 1
                    done += 1
                    current = done
                emit(
                    {
                        "kind": "progress",
                        "phase": "识别设备类型",
                        "done": current,
                        "total": len(confirmed),
                        "alive": len(confirmed),
                    }
                )
                return
            with lock:
                found.append(info)
                done += 1
                current = done
            emit({"kind": "device", "device": info})
            emit(
                {
                    "kind": "progress",
                    "phase": "识别设备类型",
                    "done": current,
                    "total": len(confirmed),
                    "alive": len(confirmed),
                }
            )

        _map(confirmed, identify, options.workers, stop)
    finally:
        hub.stop()

    emit(
        {
            "kind": "finished",
            "stopped": stop.is_set(),
            "found": len(found),
            "errors": errors,
        }
    )


def _discover(options: ScanOptions, emit, stop: threading.Event, total: int):
    alive: dict[str, bool] = {}
    ttl_by_ip: dict[str, int | None] = {}
    done = 0
    lock = threading.Lock()

    def ping_one(ip: str) -> None:
        nonlocal done
        if stop.is_set():
            return
        ok, ttl = ping_host(ip, options.timeout_ms)
        with lock:
            done += 1
            current = done
            if ok:
                alive[ip] = True
                ttl_by_ip[ip] = ttl
            current_alive = len(alive)
        if current == total or current % 5 == 0:
            emit(
                {
                    "kind": "progress",
                    "phase": "发现在线主机",
                    "done": current,
                    "total": total,
                    "alive": current_alive,
                }
            )

    _map(options.hosts, ping_one, options.workers, stop)
    return alive, ttl_by_ip


def _tcp_discover(hosts: list[str], options: ScanOptions, stop: threading.Event) -> list[str]:
    found: list[str] = []
    lock = threading.Lock()
    timeout = min(max(options.timeout_ms, 200) / 1000, 0.4)

    def check(ip: str) -> None:
        if stop.is_set():
            return
        if tcp_alive(ip, timeout, stop):
            with lock:
                found.append(ip)

    _map(hosts, check, options.workers, stop)
    return found


def _map(items: list[str], fn, workers: int, stop: threading.Event) -> None:
    pending = list(items)
    lock = threading.Lock()

    def worker() -> None:
        while not stop.is_set():
            with lock:
                if not pending:
                    return
                item = pending.pop()
            try:
                fn(item)
            except Exception:
                continue

    count = min(max(workers, 1), len(pending)) if pending else 0
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def _ip_key(ip: str) -> tuple[int, int, int, int]:
    try:
        return tuple(int(part) for part in ip.split("."))  # type: ignore[return-value]
    except ValueError:
        return (0, 0, 0, 0)
