"""Mesh 阶段 3（TUN，A+）：MSS 改写、TUN 前提/模式选择、TUN 数据面端到端（假 TUN 设备）。"""

import queue
import socket
import struct
import time
from types import SimpleNamespace

import pytest

from norain import cli as client_cli   # noqa: F401 确保 CLI 可导入
from norain import model
from norain.mesh import service, transport as mesh_transport, tun
from norain_core.errors import NorainError

from conftest import free_port
from test_mesh_client import FAST, direct_connected, make_client, wait_for
from test_mesh_server import start_mesh


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(src: str, dst: str, payload: bytes = b"", proto: int = 17) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + payload


def tcp_segment(flags: int = 0x02, mss: int | None = 1460) -> bytes:
    options = b""
    if mss is not None:
        options = b"\x02\x04" + struct.pack("!H", mss) + b"\x01\x01\x04\x02"
    data_off = (20 + len(options)) // 4
    tcp = bytearray(20)
    tcp[0:2] = struct.pack("!H", 12345)
    tcp[2:4] = struct.pack("!H", 54321)
    tcp[12] = data_off << 4
    tcp[13] = flags
    tcp[14:16] = struct.pack("!H", 65535)
    return bytes(tcp) + options


def tcp_packet(src, dst, flags=0x02, mss=1460) -> bytes:
    segment = tcp_segment(flags, mss)
    packet = bytearray(ipv4(src, dst, segment, proto=6))
    pseudo = packet[12:20] + struct.pack("!BBH", 0, 6, len(segment))
    csum = _checksum(pseudo + segment)
    packet[20 + 16:20 + 18] = struct.pack("!H", csum)
    return bytes(packet)


# ---- MSS / IPv4 --------------------------------------------------------------

def test_clamp_tcp_mss_rewrites_syn_and_checksum():
    packet = tcp_packet("10.66.0.1", "10.66.0.2", flags=0x02, mss=1460)
    clamped = tun.clamp_tcp_mss(packet, 1240)
    assert clamped != packet
    assert int.from_bytes(clamped[42:44], "big") == 1240
    assert len(clamped) == len(packet)
    # TCP 校验和验证（含校验和字段本身求和应为 0xFFFF）
    tcp = clamped[20:]
    pseudo = clamped[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
    assert _checksum(pseudo + tcp) == 0
    assert _checksum(clamped[:20]) == 0
    # 原值已小于上限 / 没有 MSS / 不是 SYN / 分片：不动
    assert tun.clamp_tcp_mss(packet, 2000) == packet
    packet_ack = tcp_packet("10.66.0.1", "10.66.0.2", flags=0x10, mss=1460)
    assert tun.clamp_tcp_mss(packet_ack, 1240) == packet_ack
    packet_synack = tcp_packet("10.66.0.1", "10.66.0.2", flags=0x12, mss=1460)
    assert tun.clamp_tcp_mss(packet_synack, 1240) == packet_synack
    no_mss = tcp_packet("10.66.0.1", "10.66.0.2", flags=0x02, mss=None)
    assert tun.clamp_tcp_mss(no_mss, 1240) == no_mss
    fragmented = bytearray(packet)
    fragmented[6:8] = b"\x00\x01"
    assert tun.clamp_tcp_mss(bytes(fragmented), 1240) == bytes(fragmented)
    assert tun.clamp_tcp_mss(b"\x60" + b"\x00" * 60, 1240) == b"\x60" + b"\x00" * 60


def test_detect_bind_for_localhost():
    spec = mesh_transport.detect_bind(("127.0.0.1", 9))
    assert spec is not None and spec[0] in ("name", "index")
    if spec[0] == "index":
        assert int(spec[1]) > 0
    else:
        assert isinstance(spec[1], str) and spec[1]


def test_ipv4_helpers():
    packet = ipv4("10.66.0.1", "10.66.0.2", b"x")
    assert tun.ipv4_src(packet) == "10.66.0.1"
    assert tun.ipv4_dst(packet) == "10.66.0.2"
    assert tun.ipv4_dst(b"") is None and tun.ipv4_src(b"\x60" + b"\x00" * 30) is None


# ---- 前提检查 / 模式选择 -------------------------------------------------------

def test_prerequisites_report_reasons(monkeypatch):
    monkeypatch.setattr(tun.sys, "platform", "win32")
    monkeypatch.setattr(tun.osutil, "is_admin", lambda: False)
    ok, reason = tun.prerequisites(SimpleNamespace(), SimpleNamespace(state=None))
    assert not ok and "管理员" in reason
    monkeypatch.setattr(tun.osutil, "is_admin", lambda: True)
    monkeypatch.setattr(tun, "find_wintun", lambda paths: None)
    ok, reason = tun.prerequisites(SimpleNamespace(), SimpleNamespace(state=None))
    assert not ok and "wintun.dll" in reason
    monkeypatch.setattr(tun.sys, "platform", "linux")
    monkeypatch.setattr(tun.osutil, "is_admin", lambda: False)
    ok, reason = tun.prerequisites(SimpleNamespace(), SimpleNamespace(state=None))
    assert not ok and "root" in reason
    monkeypatch.setattr(tun.osutil, "is_admin", lambda: True)
    monkeypatch.setattr(tun, "Path", lambda *a, **k: SimpleNamespace(exists=lambda: False))
    ok, reason = tun.prerequisites(SimpleNamespace(), SimpleNamespace(state=None))
    assert not ok and "/dev/net/tun" in reason
    monkeypatch.setattr(tun, "Path", lambda *a, **k: SimpleNamespace(exists=lambda: True))
    assert tun.prerequisites(SimpleNamespace(), SimpleNamespace(state=None)) == (True, "")


def test_mode_tun_requires_prerequisites(tmp_path, monkeypatch):
    key = tmp_path / "k"
    key.write_text("secret\n", encoding="utf-8")
    cfg, paths = make_client(tmp_path, "tun", port=free_port(socket.SOCK_DGRAM),
                             key_file=key, extra={"mode": "tun"})
    rt = service.MeshRuntime(cfg, paths, timings=FAST)
    monkeypatch.setattr(service.MeshRuntime, "_tun_prerequisites",
                        lambda self: (False, "TUN 模式需要管理员权限"))
    with pytest.raises(NorainError) as err:
        rt.start()
    assert "TUN 模式需要管理员权限" in err.value.message
    rt.stop()


def test_mode_auto_falls_back_to_forward(tmp_path, monkeypatch):
    key = tmp_path / "k"
    key.write_text("secret\n", encoding="utf-8")
    hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    hole.bind(("127.0.0.1", 0))
    port = hole.getsockname()[1]
    cfg, paths = make_client(tmp_path, "auto", port=port, key_file=key, extra={"mode": "auto"})
    rt = service.MeshRuntime(cfg, paths, timings=FAST)
    monkeypatch.setattr(service.MeshRuntime, "_tun_prerequisites",
                        lambda self: (False, "TUN 模式需要管理员权限"))
    try:
        rt.start()
        status = rt.status()
        assert status["mode"] == "forward" and status["requested_mode"] == "auto"
        assert status["tun"]["active"] is False and status["tun"]["error"] is None
        assert status["tun"]["error"] is None
    finally:
        rt.stop()
        hole.close()


# ---- TUN 数据面（假 TUN 设备，不需要管理员）---------------------------------------

class FakeTun:
    def __init__(self, name: str, mtu: int) -> None:
        self.name, self.mtu = name, mtu
        self.name = name
        self.mtu = mtu
        self.queue: queue.Queue = queue.Queue()
        self.written: list[bytes] = []
        self.closed = False

    def read_packet(self, timeout: float = 0.2) -> bytes | None:
        try:
            return self.queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def write_packet(self, data: bytes) -> bool:
        self.written.append(data)
        return True

    def close(self) -> None:
        self.closed = True

    def feed(self, packet: bytes) -> None:
        self.queue.put(packet)


def _tun_runtime(cfg, paths, devices: list):
    def factory(name, mtu):
        device = FakeTun(name, mtu)
        devices.append(device)
        return device
    return service.MeshRuntime(cfg, paths, timings=FAST, tun_device_factory=factory)


def test_tun_mode_carries_packets_and_clamps_mss(server, tmp_path):
    svc, cfg, spaths, room_key, port = start_mesh(server)
    key_file = server.home / "mesh-room.key"
    cfg_a, paths_a = make_client(tmp_path, "a", port=port, key_file=key_file, vip="10.66.0.1",
                                 extra={"mode": "tun"})
    cfg_b, paths_b = make_client(tmp_path, "b", port=port, key_file=key_file, vip="10.66.0.2",
                                 extra={"mode": "tun"})
    devs_a, devs_b = [], []
    rt_a = _tun_runtime(cfg_a, paths_a, devs_a)
    rt_b = _tun_runtime(cfg_b, paths_b, devs_b)
    try:
        rt_a.start()
        rt_b.start()
        wait_for(lambda: direct_connected(rt_a, rt_b.node_id, rt_b.node_id)
                 and direct_connected(rt_b, rt_a.node_id, rt_a.node_id), what="直连建立")
        wait_for(lambda: rt_a.status().get("tun", {}).get("active")
                 and rt_b.status().get("tun", {}).get("active"), what="TUN 会话启动")
        assert rt_a.status()["mode"] == "tun" and rt_b.status()["mode"] == "tun"
        dev_a, dev_b = devs_a[0], devs_b[0]

        packet = ipv4("10.66.0.1", "10.66.0.2", b"hello-tun")
        dev_a.feed(packet)
        wait_for(lambda: dev_b.written, what="B 收到 TUN 包")
        assert dev_b.written[0] == packet

        reply = ipv4("10.66.0.2", "10.66.0.1", b"reply-tun")
        dev_b.feed(reply)
        wait_for(lambda: dev_a.written, what="A 收到回包")
        assert dev_a.written[0] == reply

        # 入站校验：源不是该 peer 的虚拟 IP / 目的不是自己 → 丢弃
        assert not rt_b.tun.handle_inbound("10.66.0.1", ipv4("10.66.0.99", "10.66.0.2", b"x"))
        assert not rt_b.tun.handle_inbound("10.66.0.1", ipv4("10.66.0.1", "10.66.0.3", b"x"))
        # 非虚拟网段目的地址不进组网
        assert rt_a.tun.prepare_outbound(ipv4("10.66.0.1", "8.8.8.8", b"x")) is None
        # 发往自己的地址也不进组网
        assert rt_a.tun.prepare_outbound(ipv4("10.66.0.1", "10.66.0.1", b"x")) is None

        # MSS：A 的 TUN 读出 SYN(1460) → 改写成 1240 → B 的 TUN 收到
        syn = tcp_packet("10.66.0.1", "10.66.0.2", flags=0x02, mss=1460)
        dev_a.feed(syn)
        wait_for(lambda: len(dev_b.written) >= 2, what="B 收到 MSS 改写后的 SYN")
        got = dev_b.written[-1]
        assert int.from_bytes(got[42:44], "big") == 1240
        tcp = got[20:]
        pseudo = got[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
        assert _checksum(pseudo + tcp) == 0
    finally:
        rt_a.stop()
        rt_b.stop()
        svc.stop()
