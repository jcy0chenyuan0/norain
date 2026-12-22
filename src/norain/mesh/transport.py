"""Mesh 的 UDP 传输：socket 可选绑定物理网卡 + asyncio 数据报端点。

绑定物理网卡是为了让组网自己的 UDP 不被 sing-box TUN 抓走（设计 2.4 / 10 节）：
Windows 用 IP_UNICAST_IF（网卡索引），Linux 用 SO_BINDTODEVICE；也可以直接给本机 IP。
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import struct
import sys

IP_UNICAST_IF = 31          # Windows
SO_BINDTODEVICE = 25        # Linux


class DatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram) -> None:
        self.on_datagram = on_datagram

    def datagram_received(self, data: bytes, addr) -> None:
        self.on_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        pass


def normalize_addr(addr) -> tuple[str, int]:
    """把 IPv6 双栈 socket 返回的 IPv4-mapped 地址归一成 IPv4 字符串。"""
    host, port = addr[0], addr[1]
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            host = str(ip.ipv4_mapped)
        else:
            host = str(ip)
    except ValueError:
        pass
    return host, port


def bind_interface_name(sock: socket.socket, interface: str) -> None:
    """按网卡名绑定出站；失败抛 OSError（调用方决定是否降级并告警）。"""
    if os.name == "nt":
        index = socket.if_nametoindex(interface)          # Windows 友好名
        sock.setsockopt(socket.SOL_SOCKET, IP_UNICAST_IF, struct.pack("!I", index))
    elif sys.platform.startswith("linux"):
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE,
                        interface.encode("utf-8") + b"\0")
    else:
        raise OSError("当前平台不支持按网卡名绑定（可改用网卡的 IP）")


def bind_interface_index(sock: socket.socket, index: int) -> None:
    """Windows：直接用接口索引设置 IP_UNICAST_IF（网络字节序）。"""
    if os.name == "nt":
        sock.setsockopt(socket.SOL_SOCKET, IP_UNICAST_IF, struct.pack("!I", int(index)))
    else:
        raise OSError("按接口索引绑定只支持 Windows")


def _windows_index_for_ip(local_ip: str) -> int | None:
    try:
        import ctypes
        from ctypes import wintypes

        class MIB_IPADDRROW(ctypes.Structure):
            _fields_ = [("dwAddr", wintypes.DWORD), ("dwIndex", wintypes.DWORD),
                        ("dwMask", wintypes.DWORD), ("dwBCastAddr", wintypes.DWORD),
                        ("dwReasmSize", wintypes.DWORD), ("unused1", wintypes.WORD),
                        ("wType", wintypes.WORD)]

        iphlpapi = ctypes.WinDLL("iphlpapi")
        size = wintypes.ULONG(0)
        iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
        buffer = ctypes.create_string_buffer(max(size.value, 4))
        if iphlpapi.GetIpAddrTable(buffer, ctypes.byref(size), False) != 0:
            return None
        count = wintypes.DWORD.from_buffer(buffer, 0).value
        row_size = ctypes.sizeof(MIB_IPADDRROW)
        target = struct.unpack("<I", socket.inet_aton(local_ip))[0]
        for i in range(count):
            row = MIB_IPADDRROW.from_buffer(buffer, 4 + i * row_size)
            if row.dwAddr == target and row.dwIndex:
                return int(row.dwIndex)
    except Exception:  # noqa: BLE001
        return None
    return None


def _linux_ifname_for_ip(local_ip: str) -> str | None:
    try:
        import fcntl
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _index, name in socket.if_nameindex():
                request = struct.pack("256s", name.encode("utf-8")[:15])
                try:
                    result = fcntl.ioctl(probe.fileno(), 0x8915, request)  # SIOCGIFADDR
                except OSError:
                    continue
                if socket.inet_ntoa(result[20:24]) == local_ip:
                    return name
        finally:
            probe.close()
    except Exception:  # noqa: BLE001
        return None
    return None


def detect_bind(target_addr) -> tuple[str, object] | None:
    """探测到 target_addr 走的物理网卡：("name", 网卡名) 或 ("index", 接口索引)。

    用一个没发过包的 UDP connect 取本机源地址，再反查网卡；失败返回 None。
    """
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(target_addr)
            local_ip = probe.getsockname()[0]
        finally:
            probe.close()
    except OSError:
        return None
    if not local_ip or local_ip == "0.0.0.0":
        return None
    if os.name == "nt":
        index = _windows_index_for_ip(local_ip)
        return ("index", index) if index else None
    if sys.platform.startswith("linux"):
        name = _linux_ifname_for_ip(local_ip)
        return ("name", name) if name else None
    return None


async def open_udp(local_addr=("0.0.0.0", 0), *, family: int = socket.AF_INET,
                   bind_interface: str | None = None, bind_index: int | None = None):
    """创建 UDP socket 并交给 asyncio。返回 (transport, protocol, sockname, bound)。

    bind_interface 为空时用 0.0.0.0；是 IP 时绑定到该本机 IP；是网卡名时用系统接口绑定
    （失败会抛 OSError，由调用方决定告警/降级）；bind_index 是 Windows 的接口索引。
    """
    loop = asyncio.get_running_loop()
    host, port = local_addr
    if bind_interface:
        try:
            ipaddress.ip_address(bind_interface)
        except ValueError:
            pass
        else:
            host = bind_interface
            bind_interface = None
    sock = socket.socket(family, socket.SOCK_DGRAM)
    bound_interface = None
    try:
        if bind_interface:
            bind_interface_name(sock, bind_interface)
            bound_interface = bind_interface
        elif bind_index:
            bind_interface_index(sock, bind_index)
            bound_interface = f"index:{bind_index}"
        sock.bind((host, port))
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    sockname = sock.getsockname()
    protocol = DatagramProtocol(lambda data, addr: None)
    transport, _ = await loop.create_datagram_endpoint(lambda: protocol, sock=sock)
    return transport, protocol, (sockname[0], sockname[1]), bound_interface
