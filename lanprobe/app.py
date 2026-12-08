"""局域网设备探测的窗口界面。"""

from __future__ import annotations

import csv
import os
import queue
import threading
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

from lanprobe import __version__
from lanprobe.fingerprint import judge, sample_evidence
from lanprobe.models import DeviceInfo
from lanprobe.netrange import (
    HOST_LIMIT,
    RangeError,
    discover_local_subnets,
    expand_cidr,
    expand_span,
    network_of,
    order_subnets,
)
from lanprobe.probe import preferred_local_ip
from lanprobe.scanner import ScanOptions, scan

HELP_TEXT = """这个程序扫描你填写的 IPv4 范围，把在线设备列成表格。

表格四列是：设备IP地址、设备类型、设备型号、置信度。
置信度只表示对「设备类型」的把握，不表示型号一定精确到具体款式。
75% 及以上为高，45% 到 74% 为中，低于 45% 为低。
指纹不够时，类型会写成「未知设备」，型号写成「未知」。

在线判断：
• 先 Ping。同一网段里不响应 Ping 的设备，如果系统 ARP 表里出现了它的 MAC，也算在线。手机经常禁 Ping，但会响应 ARP。
• 不在本机网段里的地址，可以再用少量常用端口确认是否在线。

类型和型号来自这些公开信息，不会尝试登录或猜测密码：
• 网卡厂商（IEEE 厂商库）
• 开放端口，以及 HTTP、RTSP、SSH 自己返回的名称
• UPnP/SSDP、WS-Discovery/ONVIF、mDNS
• Windows 的 NetBIOS 名称
• SNMP 的 sysDescr，并且只使用只读团体名 public 读这一项

请只扫描你有权管理的网络。一次最多 4096 个地址。

在 Windows 上打包成不带黑色控制台的程序：
1. 安装 Python 3.9 或更高版本，安装时保留 tcl/tk。
2. 双击项目里的 build_windows.bat。
3. 打包完成后运行 dist\\LanDeviceProbe.exe。
"""


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"局域网设备探测 {__version__}")
        self.geometry("1020x700")
        self.minsize(860, 560)
        self.font_family = "TkDefaultFont"
        self._init_font()
        self._init_style()

        self.mode = tk.StringVar(value="span")
        self.start_ip = tk.StringVar(value="192.168.1.1")
        self.end_ip = tk.StringVar(value="192.168.1.254")
        self.cidr = tk.StringVar(value="192.168.1.0/24")
        self.timeout_ms = tk.IntVar(value=500)
        self.workers = tk.IntVar(value=40)
        self.tcp_fallback = tk.BooleanVar(value=True)
        self.status = tk.StringVar(value="填写 IP 段后开始扫描。请只扫描你有权管理的网络。")
        self.filter_text = tk.StringVar()
        self.count_text = tk.StringVar(value="尚未扫描")

        self.results: list[DeviceInfo] = []
        self._rows: dict[str, str] = {}
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._examples = False
        self._sort_desc: dict[str, bool] = {}
        self._nics = []

        self._build()
        self._load_nics()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Escape>", lambda _event: self.stop_scan())
        self.after(120, self._poll)

    def _init_font(self) -> None:
        families = set(tkfont.families(self))
        for name in (
            "Microsoft YaHei UI",
            "Microsoft YaHei",
            "PingFang SC",
            "Noto Sans CJK SC",
            "Source Han Sans SC",
            "WenQuanYi Micro Hei",
            "SimHei",
        ):
            if name in families:
                self.font_family = name
                break

    def _init_style(self) -> None:
        self.configure(bg="#F4F7FB")
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        family = self.font_family
        style.configure(".", background="#F4F7FB", font=(family, 10))
        style.configure("TFrame", background="#F4F7FB")
        style.configure("TLabel", background="#F4F7FB", foreground="#1C2B39", font=(family, 10))
        style.configure("Header.TLabel", font=(family, 18, "bold"), foreground="#12344D")
        style.configure("Hint.TLabel", foreground="#5C6B7A", font=(family, 9))
        style.configure("TRadiobutton", background="#F4F7FB", font=(family, 10))
        style.configure("TCheckbutton", background="#F4F7FB", font=(family, 10))
        style.configure("Treeview", rowheight=28, font=(family, 10), background="#FFFFFF", fieldbackground="#FFFFFF")
        style.configure("Treeview.Heading", font=(family, 10, "bold"), background="#E6EEF6", foreground="#12344D")
        style.configure("TEntry", padding=4)
        style.map("Treeview", background=[("selected", "#D6E7F8")], foreground=[("selected", "#12344D")])

    def _build(self) -> None:
        root = ttk.Frame(self, padding=14)
        root.grid(row=0, column=0, sticky="nsew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(3, weight=1)

        ttk.Label(root, text="局域网设备探测", style="Header.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            root,
            text="手动指定 IPv4 段，扫描在线设备，并给出设备类型、型号和类型判断的置信度。",
            style="Hint.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(2, 10))

        form = ttk.Frame(root)
        form.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        form.columnconfigure(5, weight=1)

        ttk.Radiobutton(form, text="起止 IP", value="span", variable=self.mode).grid(row=0, column=0, sticky="w")
        start = ttk.Entry(form, textvariable=self.start_ip, width=16)
        start.grid(row=0, column=1, padx=(6, 4))
        ttk.Label(form, text="到").grid(row=0, column=2)
        end = ttk.Entry(form, textvariable=self.end_ip, width=16)
        end.grid(row=0, column=3, padx=(4, 8))
        ttk.Button(form, text="填入本机网段", command=self._use_selected_nic).grid(row=0, column=4, padx=(0, 8))
        self.nic_box = ttk.Combobox(form, state="readonly", width=28)
        self.nic_box.grid(row=0, column=5, sticky="ew")
        self.nic_box.bind("<<ComboboxSelected>>", lambda _event: self._use_selected_nic())

        ttk.Radiobutton(form, text="CIDR", value="cidr", variable=self.mode).grid(row=1, column=0, sticky="w", pady=(8, 0))
        cidr = ttk.Entry(form, textvariable=self.cidr, width=16)
        cidr.grid(row=1, column=1, sticky="w", padx=(6, 4), pady=(8, 0))
        ttk.Label(form, text="例如 192.168.1.0/24，写成 192.168.1.8/24 也会按所在网段扫描").grid(
            row=1, column=2, columnspan=4, sticky="w", pady=(8, 0)
        )

        options = ttk.Frame(form)
        options.grid(row=2, column=0, columnspan=6, sticky="w", pady=(8, 0))
        ttk.Label(options, text="超时(毫秒)").grid(row=0, column=0)
        timeout = ttk.Spinbox(options, from_=200, to=3000, increment=100, textvariable=self.timeout_ms, width=7)
        timeout.grid(row=0, column=1, padx=(4, 12))
        ttk.Label(options, text="并发").grid(row=0, column=2)
        workers = ttk.Spinbox(options, from_=1, to=200, increment=10, textvariable=self.workers, width=6)
        workers.grid(row=0, column=3, padx=(4, 12))
        ttk.Checkbutton(options, text="跨网段时，Ping 不通再用常用端口确认", variable=self.tcp_fallback).grid(
            row=0, column=4, padx=(0, 12)
        )
        ttk.Label(options, text="过滤").grid(row=0, column=5)
        ttk.Entry(options, textvariable=self.filter_text, width=18).grid(row=0, column=6, padx=(4, 0))
        self.filter_text.trace_add("write", lambda *_args: self._rebuild())

        actions = ttk.Frame(root)
        actions.grid(row=3, column=0, sticky="nsew")
        actions.columnconfigure(0, weight=1)
        actions.rowconfigure(1, weight=1)

        buttons = ttk.Frame(actions)
        buttons.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        buttons.columnconfigure(4, weight=1)
        self.start_btn = tk.Button(
            buttons,
            text="开始扫描",
            command=self.start_scan,
            bg="#0F6CBD",
            fg="white",
            activebackground="#115EA3",
            activeforeground="white",
            relief="flat",
            padx=16,
            pady=6,
            font=(self.font_family, 10, "bold"),
            cursor="hand2",
        )
        self.start_btn.grid(row=0, column=0, padx=(0, 8))
        self.stop_btn = ttk.Button(buttons, text="停止", command=self.stop_scan, state="disabled")
        self.stop_btn.grid(row=0, column=1, padx=(0, 8))
        self.export_btn = ttk.Button(buttons, text="导出 CSV", command=self.export_csv, state="disabled")
        self.export_btn.grid(row=0, column=2, padx=(0, 8))
        ttk.Button(buttons, text="示例数据", command=self.load_examples).grid(row=0, column=3)
        self.progress = ttk.Progressbar(buttons, mode="determinate", maximum=100)
        self.progress.grid(row=0, column=4, sticky="ew", padx=(12, 0))

        table = ttk.Frame(actions)
        table.grid(row=1, column=0, sticky="nsew")
        table.rowconfigure(0, weight=1)
        table.columnconfigure(0, weight=1)
        columns = ("ip", "device_type", "model", "confidence")
        self.tree = ttk.Treeview(table, columns=columns, show="headings", selectmode="browse")
        headings = {
            "ip": "设备IP地址",
            "device_type": "设备类型",
            "model": "设备型号",
            "confidence": "置信度",
        }
        widths = {"ip": 150, "device_type": 150, "model": 280, "confidence": 90}
        for key, title in headings.items():
            self.tree.heading(key, text=title, command=lambda column=key: self._sort(column))
            anchor = "center" if key == "confidence" else "w"
            self.tree.column(key, width=widths[key], anchor=anchor, stretch=key == "model")
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        self.tree.tag_configure("high", foreground="#0E6B2C")
        self.tree.tag_configure("mid", foreground="#8A5A00")
        self.tree.tag_configure("low", foreground="#3D4A57")
        self.tree.tag_configure("odd", background="#F8FBFE")
        self.tree.tag_configure("even", background="#FFFFFF")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-3>", self._popup)
        self.tree.bind("<Control-c>", lambda _event: self._copy_ip())

        detail_frame = ttk.Frame(actions)
        detail_frame.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        detail_frame.columnconfigure(0, weight=1)
        ttk.Label(detail_frame, text="选中一行后，在这里查看判断依据").grid(row=0, column=0, sticky="w")
        detail_body = ttk.Frame(detail_frame)
        detail_body.grid(row=1, column=0, sticky="ew", pady=(4, 0))
        detail_body.columnconfigure(0, weight=1)
        self.detail = tk.Text(
            detail_body,
            height=6,
            wrap="word",
            relief="flat",
            bg="#F8FAFC",
            fg="#1C2B39",
            font=(self.font_family, 10),
            padx=10,
            pady=8,
        )
        detail_scroll = ttk.Scrollbar(detail_body, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=detail_scroll.set, state="disabled")
        self.detail.grid(row=0, column=0, sticky="ew")
        detail_scroll.grid(row=0, column=1, sticky="ns")

        footer = ttk.Frame(root)
        footer.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        footer.columnconfigure(0, weight=1)
        ttk.Label(footer, textvariable=self.status).grid(row=0, column=0, sticky="w")
        ttk.Label(footer, textvariable=self.count_text).grid(row=0, column=1, sticky="e", padx=(12, 0))
        ttk.Label(
            footer,
            text="置信度衡量的是设备类型。高 ≥ 75%，中 ≥ 45%，低 < 45%。型号未知时仍可能判断出类型。",
            style="Hint.TLabel",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 0))

        for entry in (start, end, cidr, timeout, workers):
            entry.bind("<Return>", lambda _event: self.start_scan())

        menu = tk.Menu(self)
        file_menu = tk.Menu(menu, tearoff=0)
        file_menu.add_command(label="导出 CSV", command=self.export_csv)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self._on_close)
        menu.add_cascade(label="文件", menu=file_menu)
        help_menu = tk.Menu(menu, tearoff=0)
        help_menu.add_command(label="使用说明", command=self.show_help)
        help_menu.add_command(label="载入示例数据", command=self.load_examples)
        help_menu.add_command(label="关于", command=self.show_about)
        menu.add_cascade(label="帮助", menu=help_menu)
        self.config(menu=menu)
        self._menu = tk.Menu(self, tearoff=0)
        self._menu.add_command(label="复制 IP", command=self._copy_ip)

    def _load_nics(self) -> None:
        try:
            items = order_subnets(discover_local_subnets(), preferred_local_ip())
        except Exception:
            items = []
        self._nics = items
        if not items:
            self.nic_box["values"] = ("未检测到本机 IPv4",)
            self.nic_box.current(0)
            self.status.set("没有检测到可用的本机 IPv4，请手动填写扫描范围。")
            return
        self.nic_box["values"] = [self._nic_label(item) for item in items]
        self.nic_box.current(0)
        self._use_selected_nic()

    def _nic_label(self, item) -> str:
        note = "，范围较大已收成 /24" if item.truncated else ""
        label = f" {item.label}" if item.label else ""
        return f"{item.network} ({item.ip}){label}{note}"

    def _use_selected_nic(self) -> None:
        index = self.nic_box.current()
        if index < 0 or index >= len(self._nics):
            return
        item = self._nics[index]
        self.mode.set("span")
        self.start_ip.set(item.start)
        self.end_ip.set(item.end)
        self.cidr.set(item.network)
        if item.assumed_prefix:
            self.status.set(
                f"读不到子网掩码，已按本机地址 {item.ip} 估计为 {item.start} 到 {item.end}。不对的话直接改。"
            )
        elif item.truncated:
            self.status.set(
                f"本机网段 {item.network} 超过 {HOST_LIMIT} 个地址，已先填入 {item.start} 到 {item.end}。需要其他地址请自行修改。"
            )
        else:
            self.status.set(f"已填入本机网段 {item.network}，本机地址 {item.ip}。")

    def start_scan(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        try:
            hosts = self._hosts_from_form()
            timeout_ms = self._read_int(self.timeout_ms, 200, 3000, "超时")
            workers = self._read_int(self.workers, 1, 200, "并发")
        except RangeError as exc:
            messagebox.showerror("范围无效", str(exc), parent=self)
            return
        self._clear_results()
        self._examples = False
        self._stop = threading.Event()
        self._set_running(True)
        self.progress["value"] = 0
        self.status.set(f"准备扫描 {len(hosts)} 个地址")
        options = ScanOptions(
            hosts=hosts,
            timeout_ms=timeout_ms,
            workers=workers,
            tcp_fallback=bool(self.tcp_fallback.get()),
            networks=self._local_networks(),
        )
        self._worker = threading.Thread(
            target=scan,
            args=(options, self._queue.put, self._stop),
            name="lan-scan",
            daemon=True,
        )
        self._worker.start()

    def stop_scan(self) -> None:
        if self._worker and self._worker.is_alive():
            self._stop.set()
            self.status.set("正在停止，已发出的探测会很快结束。")

    def load_examples(self) -> None:
        if self._worker and self._worker.is_alive():
            messagebox.showinfo("正在扫描", "扫描进行中，停止后再看示例。", parent=self)
            return
        self._clear_results()
        self._examples = True
        for evidence in sample_evidence():
            self._add_device(judge(evidence))
        self.status.set("当前表格是内置示例，用来预览四列的含义，不是扫描结果。点击「开始扫描」会清空它。")
        self._refresh_count()
        self._select_first()

    def export_csv(self) -> None:
        if not self.results:
            messagebox.showinfo("没有数据", "表格里还没有设备。", parent=self)
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            title="导出 CSV",
            defaultextension=".csv",
            filetypes=[("CSV 文件", "*.csv")],
            initialfile="局域网设备.csv",
        )
        if not path:
            return
        rows = sorted(self.results, key=lambda item: _ip_key(item.ip))
        with open(path, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(["设备IP地址", "设备类型", "设备型号", "置信度", "MAC地址", "厂商", "主机名", "开放端口", "判断依据"])
            for item in rows:
                writer.writerow(
                    [
                        item.ip,
                        item.device_type,
                        item.model,
                        f"{item.confidence}%",
                        item.mac,
                        item.vendor,
                        item.hostname,
                        " ".join(str(port) for port in item.open_ports),
                        " | ".join(item.reasons),
                    ]
                )
        self.status.set(f"已导出 {len(rows)} 行到 {path}")

    def show_help(self) -> None:
        window = tk.Toplevel(self)
        window.title("使用说明")
        window.geometry("640x520")
        window.transient(self)
        text = tk.Text(window, wrap="word", padx=16, pady=12, font=(self.font_family, 10), relief="flat")
        text.pack(fill="both", expand=True)
        text.insert("1.0", HELP_TEXT)
        text.configure(state="disabled")
        ttk.Button(window, text="关闭", command=window.destroy).pack(pady=8)

    def show_about(self) -> None:
        messagebox.showinfo(
            "关于",
            f"局域网设备探测 {__version__}\n\n"
            "用 Ping、ARP 和公开的服务信息判断局域网设备类型。\n"
            "厂商数据来自 Wireshark 发布的 IEEE OUI 快照，已随程序打包，扫描时不需要上网。",
            parent=self,
        )

    def _hosts_from_form(self) -> list[str]:
        if self.mode.get() == "cidr":
            return expand_cidr(self.cidr.get())
        return expand_span(self.start_ip.get(), self.end_ip.get())

    def _local_networks(self):
        networks = []
        for item in self._nics:
            try:
                networks.append(network_of(item))
            except Exception:
                continue
        return networks

    def _read_int(self, variable: tk.IntVar, low: int, high: int, label: str) -> int:
        try:
            value = int(variable.get())
        except (tk.TclError, TypeError, ValueError) as exc:
            raise RangeError(f"{label}需要填写整数。") from exc
        if value < low or value > high:
            raise RangeError(f"{label}需要在 {low} 到 {high} 之间。")
        return value

    def _poll(self) -> None:
        try:
            while True:
                event = self._queue.get_nowait()
                self._handle(event)
        except queue.Empty:
            pass
        self.after(120, self._poll)

    def _handle(self, event: dict) -> None:
        kind = event.get("kind")
        if kind == "status":
            self.status.set(event.get("text", ""))
        elif kind == "progress":
            total = max(int(event.get("total") or 1), 1)
            done = int(event.get("done") or 0)
            self.progress["value"] = max(0, min(100, done * 100 / total))
            phase = event.get("phase") or "扫描"
            alive = event.get("alive")
            if phase == "发现在线主机":
                self.status.set(f"{phase} {done}/{total}，已发现 {alive} 台")
            else:
                self.status.set(f"{phase} {done}/{total}")
        elif kind == "device":
            device = event.get("device")
            if isinstance(device, DeviceInfo):
                self._add_device(device)
                self._refresh_count()
        elif kind == "error":
            self.status.set(event.get("message", "扫描出错"))
        elif kind == "finished":
            self._set_running(False)
            self.progress["value"] = 100
            found = int(event.get("found") or 0)
            errors = int(event.get("errors") or 0)
            if event.get("stopped"):
                text = f"已停止。已识别 {found} 台。"
            elif found == 0:
                text = "扫描完成，没有发现在线设备。请确认 IP 段，以及本机是否能到达这个网段。"
            else:
                text = f"扫描完成，共 {found} 台在线设备。"
            if errors:
                text += f" 另有 {errors} 个地址识别出错，已跳过。"
            self.status.set(text)
            self._refresh_count()
            self._select_first()

    def _add_device(self, info: DeviceInfo) -> None:
        self.results = [item for item in self.results if item.ip != info.ip]
        self.results.append(info)
        self.results.sort(key=lambda item: _ip_key(item.ip))
        if not self._matches(info):
            old = self._rows.pop(info.ip, None)
            if old and self.tree.exists(old):
                self.tree.delete(old)
            return
        self._upsert_row(info)

    def _upsert_row(self, info: DeviceInfo) -> None:
        values = (info.ip, info.device_type, info.model, f"{info.confidence}%")
        tags = (info.confidence_tag(), "odd" if len(self.tree.get_children()) % 2 else "even")
        existing = self._rows.get(info.ip)
        if existing and self.tree.exists(existing):
            self.tree.item(existing, values=values, tags=tags)
            return
        index = "end"
        ip_key = _ip_key(info.ip)
        for position, iid in enumerate(self.tree.get_children()):
            other = self.tree.set(iid, "ip")
            if _ip_key(other) > ip_key:
                index = position
                break
        iid = self.tree.insert("", index, values=values, tags=tags)
        self._rows[info.ip] = iid

    def _rebuild(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()
        for info in sorted(self.results, key=lambda item: _ip_key(item.ip)):
            if self._matches(info):
                self._upsert_row(info)
        self._refresh_count()

    def _matches(self, info: DeviceInfo) -> bool:
        needle = self.filter_text.get().strip().lower()
        if not needle:
            return True
        blob = " ".join((info.ip, info.device_type, info.model, info.vendor, info.hostname)).lower()
        return needle in blob

    def _sort(self, column: str) -> None:
        children = list(self.tree.get_children())
        if not children:
            return
        descending = self._sort_desc.get(column, column == "confidence")

        def key(iid: str):
            value = self.tree.set(iid, column)
            if column == "confidence":
                try:
                    return int(value.rstrip("%") or 0)
                except ValueError:
                    return 0
            if column == "ip":
                return _ip_key(value)
            return value

        ordered = sorted(children, key=key, reverse=descending)
        for index, iid in enumerate(ordered):
            self.tree.move(iid, "", index)
        self._sort_desc[column] = not descending

    def _select_first(self) -> None:
        if self.tree.selection():
            return
        children = self.tree.get_children()
        if not children:
            return
        self.tree.selection_set(children[0])
        self.tree.focus(children[0])
        self._on_select()

    def _on_select(self, _event=None) -> None:
        selected = self.tree.selection()
        if not selected:
            return
        ip = self.tree.set(selected[0], "ip")
        info = next((item for item in self.results if item.ip == ip), None)
        if info is None:
            return
        self._set_detail(format_detail(info))

    def _popup(self, event) -> None:
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self._menu.tk_popup(event.x_root, event.y_root)

    def _copy_ip(self) -> None:
        selected = self.tree.selection()
        if not selected:
            return
        ip = self.tree.set(selected[0], "ip")
        self.clipboard_clear()
        self.clipboard_append(ip)
        self.status.set(f"已复制 {ip}")

    def _set_detail(self, text: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _clear_results(self) -> None:
        self.results.clear()
        self._rows.clear()
        self.tree.delete(*self.tree.get_children())
        self._set_detail("")
        self._refresh_count()

    def _refresh_count(self) -> None:
        shown = len(self.tree.get_children())
        total = len(self.results)
        prefix = "示例 " if self._examples else ""
        if total == 0:
            self.count_text.set("0 台")
        elif shown != total:
            self.count_text.set(f"{prefix}显示 {shown} / {total} 台")
        else:
            self.count_text.set(f"{prefix}{total} 台")
        self.export_btn.configure(state="normal" if total else "disabled")

    def _set_running(self, running: bool) -> None:
        if running:
            self.start_btn.configure(state="disabled", bg="#B7C6D6")
            self.stop_btn.configure(state="normal")
        else:
            self.start_btn.configure(state="normal", bg="#0F6CBD")
            self.stop_btn.configure(state="disabled")

    def _on_close(self) -> None:
        self._stop.set()
        self.destroy()


def format_detail(info: DeviceInfo) -> str:
    lines = [
        f"设备IP地址：{info.ip}",
        f"设备类型：{info.device_type}",
        f"设备型号：{info.model}",
        f"置信度：{info.confidence}%（{info.confidence_band()}）",
        "",
        "类型是怎么判断的",
    ]
    if info.reasons:
        lines.extend(f"• {item}" for item in info.reasons)
    else:
        lines.append("• 没有形成有效判断")
    lines.append("")
    lines.append("观察到的信息")
    if info.observations:
        lines.extend(f"• {item}" for item in info.observations)
    else:
        lines.append("• 除了地址在线，没有拿到更多信息")
    return "\n".join(lines)


def _ip_key(ip: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in ip.split("."))
    except ValueError:
        return (0, 0, 0, 0)


def enable_dpi() -> None:
    if os.name != "nt":
        return
    import ctypes

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def main() -> None:
    enable_dpi()
    app = App()
    app.mainloop()
