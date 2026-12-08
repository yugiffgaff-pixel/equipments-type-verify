# 局域网设备探测

扫描一段你指定的 IPv4 地址，找出其中的在线设备，并用表格给出四项结果：

| 列 | 含义 |
| --- | --- |
| 设备IP地址 | 这台设备的 IPv4 地址 |
| 设备类型 | 例如路由器/网关、Windows 电脑、网络打印机、网络摄像头 |
| 设备型号 | 能识别到的产品型号；识别不到时写「未知」 |
| 置信度 | 对**设备类型**这一判断有多大把握，不是型号的精确程度 |

75% 及以上是高，45% 到 74% 是中，低于 45% 是低。指纹不够时，类型写成「未知设备」。

请只扫描你有权管理的网络。一次最多 4096 个地址。

## 直接运行

需要 Python 3.9 或更高版本，并且带 tkinter。Windows 官网安装包默认包含 tkinter。

```bat
py -3 main.py
```

在窗口里填写起止 IP，或填写 `192.168.1.0/24` 这种 CIDR。点「填入本机网段」会按当前网卡把范围填好。点「示例数据」可以先看表格长什么样，那不是扫描结果。

同一网段里，程序用 Ping 和系统 ARP 表发现设备。不响应 Ping 的手机，只要回应了 ARP，也会出现在表里。跨网段时，可以勾选再用少量常用端口确认在线。

类型判断只用设备自己公开的信息：网卡厂商、开放端口、HTTP / RTSP / SSH 横幅、UPnP、mDNS、ONVIF、NetBIOS 名称，以及 SNMP 的 `sysDescr`。SNMP 只读团体名 `public` 的这一项，不会尝试密码，也不会登录设备。

选中一行可以看到判断依据。导出的 CSV 是带 BOM 的 UTF-8，Excel 能直接打开中文。

## 在 Windows 上打包成窗口程序

1. 安装 [Python](https://www.python.org/downloads/windows/)，安装时勾选 **tcl/tk and IDLE**。
2. 双击 `build_windows.bat`。
3. 打包完成后，双击 `dist\LanDeviceProbe.exe`。这个程序没有黑色控制台窗口。

部分杀毒软件会把 PyInstaller 打出来的单文件 exe 误报，这是这种打包方式的常见情况。可以从源码运行 `py -3 main.py`，效果相同。

厂商名称来自 Wireshark 发布的 IEEE OUI 快照，已经放在 `lanprobe/data/manuf.gz` 里，扫描时不需要联网。
