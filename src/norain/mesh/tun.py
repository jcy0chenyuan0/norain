"""Mesh LAN 的 TUN 数据面（A+）：独立 TUN 只承载 10.66.0.0/24，与 sing-box TUN 并存。

- Linux：/dev/net/tun（TUNSETIFF，IFF_TUN|IFF_NO_PI），路由由 `ip addr replace <vip>/24 dev <name>`
  自动产生的 /24 直连路由给出，绝不加默认路由；
- Windows：Wintun（wintun.dll，ctypes 直接调用），用 netsh 给适配器配静态 IP /24（同样只有 /24 路由）；
- MSS：出方向对 IPv4 TCP SYN 的 MSS 选项改写成 ≤ mtu-40 并重算 TCP 校验和（MTU 1280 → 1240）；
- 入方向只接受「源地址 == 对端虚拟 IP、目的地址 == 自己虚拟 IP」的 IPv4 包；
- 传输 socket 绑定物理网卡由 service 的 transport 负责（本文件不含）。

设计：docs/reference/mesh-lan-design.md 2.2 A+ / 2.4 / 3.1。
"""

from __future__ import annotations

import ctypes
import os
import select
import socket
import struct
import sys
import threading
import time
from pathlib import Path

from norain_core import osutil

IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454CA
WINTUN_MTU = 1280


class TunError(RuntimeError):
    pass


# ---- 纯逻辑：IPv4 解析 / MSS 改写 ----------------------------------------------

def ipv4_dst(packet: bytes) -> str | None:
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    return socket.inet_ntoa(packet[16:20])


def ipv4_src(packet: bytes) -> str | None:
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    return socket.inet_ntoa(packet[12:16])


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def clamp_tcp_mss(packet: bytes, max_mss: int) -> bytes:
    """IPv4 TCP SYN（不含 ACK）里的 MSS 选项改成 min(原值, max_mss)，重算 TCP 校验和。

    不是 SYN、没有 MSS 选项、或原值已 ≤ max_mss 时原样返回。
    """
    if len(packet) < 40 or (packet[0] >> 4) != 4:
        return packet
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 20:
        return packet
    total_len = int.from_bytes(packet[2:4], "big")
    if total_len < ihl + 20 or total_len > len(packet):
        return packet
    if int.from_bytes(packet[6:8], "big") & 0x1FFF:
        return packet                                    # 分片，不碰
    if packet[9] != 6:
        return packet                                    # 非 TCP
    tcp = bytearray(packet[ihl:total_len])
    data_off = (tcp[12] >> 4) * 4
    if data_off < 20 or data_off > len(tcp):
        return packet
    flags = tcp[13]
    if not (flags & 0x02) or (flags & 0x10):
        return packet                                    # 只要 SYN、不要 SYN-ACK
    options = bytearray(tcp[20:data_off])
    index = 0
    changed = False
    while index < len(options):
        kind = options[index]
        if kind == 0:
            break
        if kind == 1:
            index += 1
            continue
        if index + 1 >= len(options):
            break
        length = options[index + 1]
        if length < 2 or index + length > len(options):
            break
        if kind == 2 and length == 4:
            old = int.from_bytes(options[index + 2:index + 4], "big")
            new = min(old, max_mss)
            if new != old:
                options[index + 2:index + 4] = new.to_bytes(2, "big")
                changed = True
            break
        index += length
    if not changed:
        return packet
    tcp[20:data_off] = options
    tcp[16:18] = b"\x00\x00"
    pseudo = (packet[12:16] + packet[16:20]
              + struct.pack("!BBH", 0, 6, len(tcp)))
    tcp[16:18] = _checksum(pseudo + bytes(tcp)).to_bytes(2, "big")
    out = bytearray(packet[:total_len])
    out[ihl:total_len] = tcp
    return bytes(out)


# ---- TUN 设备（平台实现）-------------------------------------------------------

class LinuxTun:
    def __init__(self, name: str, mtu: int = WINTUN_MTU) -> None:
        import fcntl
        self.fd = os.open("/dev/net/tun", os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
        request = struct.pack("16sH22s", name.encode("utf-8")[:15], IFF_TUN | IFF_NO_PI,
                              b"\0" * 22)
        try:
            result = fcntl.ioctl(self.fd, TUNSETIFF, request)
        except OSError as e:
            os.close(self.fd)
            raise TunError(f"TUNSETIFF 失败：{e}") from None
        self.name = result[:16].split(b"\0", 1)[0].decode("utf-8", "replace") or name
        self.mtu = mtu
        self._closed = False

    def read_packet(self, timeout: float = 0.2) -> bytes | None:
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return None
        try:
            data = os.read(self.fd, 2048)
        except OSError:
            return None
        return data or None

    def write_packet(self, data: bytes) -> bool:
        try:
            os.write(self.fd, data)
            return True
        except OSError:
            return False

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                os.close(self.fd)
            except OSError:
                pass


class WindowsWintun:
    """Wintun 的最小 ctypes 封装（只用到 create/open/start session/收发/等待）。"""

    def __init__(self, name: str, mtu: int, dll_path: Path) -> None:
        self.name = name
        self.mtu = mtu
        self._dll_path = Path(dll_path)
        try:
            self._dll = ctypes.WinDLL(str(self._dll_path))
        except OSError as e:
            raise TunError(f"加载 {self._dll_path} 失败：{e}") from None
        from ctypes import wintypes
        self._wintypes = wintypes
        dll = self._dll
        dll.WintunOpenAdapter.argtypes = [wintypes.LPCWSTR]
        dll.WintunOpenAdapter.restype = ctypes.c_void_p
        dll.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
        dll.WintunCreateAdapter.restype = ctypes.c_void_p
        dll.WintunCloseAdapter.argtypes = [ctypes.c_void_p]
        dll.WintunStartSession.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        dll.WintunStartSession.restype = ctypes.c_void_p
        dll.WintunEndSession.argtypes = [ctypes.c_void_p]
        dll.WintunGetReadWaitEvent.argtypes = [ctypes.c_void_p]
        dll.WintunGetReadWaitEvent.restype = ctypes.c_void_p
        dll.WintunReceivePacket.argtypes = [ctypes.c_void_p,
                                            ctypes.POINTER(wintypes.DWORD)]
        dll.WintunReceivePacket.restype = ctypes.c_void_p
        dll.WintunReleaseReceivePacket.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        dll.WintunAllocateSendPacket.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        dll.WintunAllocateSendPacket.restype = ctypes.c_void_p
        dll.WintunSendPacket.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        self._kernel32.WaitForSingleObject.restype = wintypes.DWORD
        adapter = dll.WintunOpenAdapter(name) or dll.WintunCreateAdapter(name, "norain-mesh", None)
        if not adapter:
            raise TunError(f"WintunCreateAdapter 失败（WinError {ctypes.get_last_error()}）")
        self._adapter = adapter
        session = dll.WintunStartSession(adapter, 0x400000)      # 4 MB 环形缓冲
        if not session:
            dll.WintunCloseAdapter(adapter)
            self._adapter = None
            raise TunError(f"WintunStartSession 失败（WinError {ctypes.get_last_error()}）")
        self._session = session
        self._event = dll.WintunGetReadWaitEvent(session)
        self._closed = False

    def read_packet(self, timeout: float = 0.2) -> bytes | None:
        deadline = time.monotonic() + max(0.0, timeout)
        dll = self._dll
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            rc = self._kernel32.WaitForSingleObject(self._event, max(1, int(remaining * 1000)))
            if rc != 0:                                      # WAIT_TIMEOUT
                return None
            size = self._wintypes.DWORD(0)
            pointer = dll.WintunReceivePacket(self._session, ctypes.byref(size))
            if not pointer:
                continue
            try:
                data = ctypes.string_at(pointer, size.value)
            finally:
                dll.WintunReleaseReceivePacket(self._session, pointer)
            return data

    def write_packet(self, data: bytes) -> bool:
        dll = self._dll
        pointer = dll.WintunAllocateSendPacket(self._session, len(data))
        if not pointer:
            return False
        ctypes.memmove(pointer, data, len(data))
        dll.WintunSendPacket(self._session, pointer)
        return True

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        dll = self._dll
        try:
            if getattr(self, "_session", None):
                dll.WintunEndSession(self._session)
        except Exception:  # noqa: BLE001
            pass
        try:
            if getattr(self, "_adapter", None):
                dll.WintunCloseAdapter(self._adapter)
        except Exception:  # noqa: BLE001
            pass


def find_wintun(paths) -> Path | None:
    """按顺序找 wintun.dll：NORAIN_WINTUN → <state>/mesh/wintun.dll → 包目录。"""
    candidates = []
    env = os.environ.get("NORAIN_WINTUN")
    if env:
        candidates.append(Path(env))
    if paths is not None:
        candidates.append(paths.state / "mesh" / "wintun.dll")
    candidates.append(Path(__file__).resolve().parent / "wintun.dll")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def prerequisites(cfg_mesh, paths) -> tuple[bool, str]:
    """TUN 模式的前提：管理员 + 平台设备可用（Windows 还要 wintun.dll）。"""
    if sys.platform == "win32":
        if not osutil.is_admin():
            return False, "TUN 模式需要管理员权限"
        if find_wintun(paths) is None:
            return False, ("找不到 wintun.dll（放到 <state>/mesh/wintun.dll，"
                           "或用环境变量 NORAIN_WINTUN 指定）")
        return True, ""
    if sys.platform.startswith("linux"):
        if not osutil.is_admin():
            return False, "TUN 模式需要 root 权限（sudo / root 运行 norain）"
        if not Path("/dev/net/tun").exists():
            return False, "没有 /dev/net/tun（内核没开 TUN 或容器没挂载）"
        return True, ""
    return False, f"当前平台（{sys.platform}）不支持 mesh 的 TUN 模式"


def create_device(name: str, mtu: int = WINTUN_MTU, *, paths=None):
    if sys.platform == "win32":
        dll = find_wintun(paths)
        if dll is None:
            raise TunError("找不到 wintun.dll（放到 <state>/mesh/wintun.dll 或设置 NORAIN_WINTUN）")
        return WindowsWintun(name, mtu, dll)
    if sys.platform.startswith("linux"):
        return LinuxTun(name, mtu)
    raise TunError(f"当前平台（{sys.platform}）不支持 TUN")


def configure(name: str, virtual_ip: str, mtu: int = WINTUN_MTU) -> None:
    """只配虚拟地址 /24 与 MTU；/24 直连路由由系统随着地址自动产生，不加默认路由。"""
    if sys.platform == "win32":
        osutil.run_checked(["netsh", "interface", "ipv4", "set", "address",
                            f"name={name}", "static", virtual_ip, "255.255.255.0"],
                           what="配置 mesh TUN 地址", module="mesh", timeout=20)
        osutil.run_checked(["netsh", "interface", "ipv4", "set", "subinterface",
                            f"name={name}", f"mtu={mtu}", "store=active"],
                           what="设置 mesh TUN MTU", module="mesh", timeout=20)
    elif sys.platform.startswith("linux"):
        osutil.run_checked(["ip", "link", "set", "dev", name, "mtu", str(mtu), "up"],
                           what="启用 mesh TUN", module="mesh", timeout=20)
        osutil.run_checked(["ip", "addr", "replace", f"{virtual_ip}/24", "dev", name],
                           what="配置 mesh TUN 地址", module="mesh", timeout=20)
    else:
        raise TunError(f"当前平台（{sys.platform}）不支持 TUN")


def cleanup(name: str, virtual_ip: str) -> None:
    if sys.platform == "win32":
        osutil.run(["netsh", "interface", "ipv4", "delete", "address",
                    f"name={name}", f"addr={virtual_ip}"], timeout=20)
    elif sys.platform.startswith("linux"):
        osutil.run(["ip", "link", "del", "dev", name], timeout=20)


class TunSession:
    """TUN 与 mesh 运行时之间的桥：读线程收包 → loop 线程发；入站包校验后写回 TUN。"""

    def __init__(self, device, *, virtual_ip: str, subnet, mtu: int, mss_clamp: bool,
                 loop, on_packet, log=None) -> None:
        self.device = device
        self.virtual_ip = virtual_ip
        self.subnet = subnet
        self.mtu = mtu
        self.max_mss = (mtu - 40) if (mss_clamp and mtu > 100) else None
        self.loop = loop
        self.on_packet = on_packet
        self.log = log
        self.stats = {"out": 0, "in": 0, "dropped": 0}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._reader, name="norain-mesh-tun", daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        while not self._stop.is_set():
            try:
                packet = self.device.read_packet(0.2)
            except Exception:  # noqa: BLE001 设备被关闭等
                break
            if not packet:
                continue
            processed = self.prepare_outbound(packet)
            if processed is None:
                self.stats["dropped"] += 1
                continue
            out_packet, dst_ip = processed
            try:
                self.loop.call_soon_threadsafe(self.on_packet, out_packet, dst_ip)
            except Exception:  # noqa: BLE001
                break

    def prepare_outbound(self, packet: bytes) -> tuple[bytes, str] | None:
        """校验出站包（只放行虚拟网段），做 MSS 改写；返回 (packet, dst_ip) 或 None。"""
        if len(packet) < 20 or (packet[0] >> 4) != 4:
            return None
        dst = ipv4_dst(packet)
        if dst is None:
            return None
        try:
            import ipaddress
            ip = ipaddress.IPv4Address(dst)
        except ValueError:
            return None
        if ip not in self.subnet or str(ip) == self.virtual_ip:
            return None
        if self.max_mss:
            packet = clamp_tcp_mss(packet, self.max_mss)
        self.stats["out"] += 1
        return packet, dst

    def handle_inbound(self, sender_virtual_ip: str | None, packet: bytes) -> bool:
        """来自 peer 的 IPv4 包：源必须是该 peer 的虚拟 IP、目的必须是自己，才写进 TUN。"""
        if not sender_virtual_ip or len(packet) < 20 or (packet[0] >> 4) != 4:
            self.stats["dropped"] += 1
            return False
        if ipv4_src(packet) != sender_virtual_ip or ipv4_dst(packet) != self.virtual_ip:
            self.stats["dropped"] += 1
            return False
        if not self.device.write_packet(packet):
            self.stats["dropped"] += 1
            return False
        self.stats["in"] += 1
        return True

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(2.0)
        try:
            self.device.close()
        except Exception:  # noqa: BLE001
            pass
