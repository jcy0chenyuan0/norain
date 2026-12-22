"""Mesh 阶段 2a：客户端运行时——信令、打洞握手、直连、中继兜底与升级、缓存冷启动、HTTPS 回源。"""

import os
import socket
import time

from norain import model
from norain import paths as client_paths
from norain.mesh import service
from norain_core import mesh_protocol as mp
from norain_server import mesh, subscription
from norain_server.model import load_config
from norain_server.paths import Paths as ServerPaths

from conftest import free_port
from test_mesh_server import ROOM_ID, mesh_extra, start_mesh

FAST = service.Timings(
    tick=0.05, punch_interval=0.08, punch_round=0.4, punch_rounds=2,
    handshake_timeout=0.5, hello_retransmit=0.15, repunch_interval=0.7,
    keepalive_interval=0.25, direct_timeout=1.0, relay_wait=0.7, backoff_base=0.2,
    backoff_max=0.8, cache_probe_budget=0.25, cache_write_min_interval=0.1,
    join_retry_max=0.8, udp_rpc_timeout=0.3, udp_rpc_retries=2,
    endpoint_probe_interval=0.8, event_wait=2.0)


def wait_for(predicate, timeout=10.0, interval=0.05, what="condition"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"等待 {what} 超时（{timeout} 秒）；最后状态：{last!r}")


def make_client(tmp_path, name, *, port, key_file, vip="", https_fallback="",
                server="127.0.0.1", extra=None):
    mesh_cfg = {"enabled": True, "room": ROOM_ID, "room_key_ref": f"file:{key_file.as_posix()}",
                "server": server, "port": port, "virtual_ip": vip, "mode": "forward",
                "https_fallback": https_fallback}
    if extra:
        mesh_cfg.update(extra)
    cfg = model.parse({"schema": 1,
                       "proxy": {"server": "127.0.0.1", "credential_ref": "file:/nonexistent"},
                       "mesh": mesh_cfg})
    root = tmp_path / name
    paths = client_paths.Paths.from_env(
        {"NORAIN_HOME": str(root / "home"), "NORAIN_STATE": str(root / "state"),
         "NORAIN_CONFIG": str(root / "cfg.toml")}, platform=os.name)
    return cfg, paths


def make_runtime(cfg, paths):
    received = []
    rt = service.MeshRuntime(cfg, paths, timings=FAST,
                             on_ipv4=lambda peer, data: received.append((peer, data)))
    return rt, received


def peer_of(rt, node_id):
    for item in rt.status().get("peers", []):
        if item["node"] == node_id:
            return item
    return None


def direct_connected(rt, node_id, other_node):
    peer = peer_of(rt, other_node)
    return bool(peer and peer["state"] == "connected" and peer["path"] == "direct")


def relay_connected(rt, other_node):
    peer = peer_of(rt, other_node)
    return bool(peer and peer["state"] == "connected" and peer["path"] == "relay")


def test_direct_connection_data_and_cold_start_without_server(server, tmp_path):
    svc, cfg, spaths, room_key, port = start_mesh(server)
    key_file = server.home / "mesh-room.key"
    cfg_a, paths_a = make_client(tmp_path, "a", port=port, key_file=key_file, vip="10.66.0.1")
    cfg_b, paths_b = make_client(tmp_path, "b", port=port, key_file=key_file)
    rt_a, recv_a = make_runtime(cfg_a, paths_a)
    rt_b, recv_b = make_runtime(cfg_b, paths_b)
    hole = None
    try:
        rt_a.start()
        rt_b.start()
        wait_for(lambda: rt_a.status().get("joined") and rt_b.status().get("joined"), what="JOIN")
        wait_for(lambda: direct_connected(rt_a, rt_b.node_id, rt_b.node_id)
                 and direct_connected(rt_b, rt_a.node_id, rt_a.node_id), what="直连建立")
        assert rt_a.status()["virtual_ip"] == "10.66.0.1"
        assert rt_b.status()["virtual_ip"] == "10.66.0.2"
        assert rt_a.status()["mode"] == "forward"
        # 直连时服务器不应有中继会话
        assert svc.status()["relay_sessions"] == 0
        # 数据面：A → B
        payload = b"\x45" + bytes(range(1, 40))
        assert rt_a.send_payload(rt_b.node_id, mp.PROTO_IPV4, payload)
        wait_for(lambda: recv_b, what="B 收到载荷")
        assert recv_b[0] == (rt_a.node_id, payload)
        # 缓存写盘
        wait_for(lambda: (paths_a.state / "mesh" / "cache.bin").exists()
                 and (paths_b.state / "mesh" / "cache.bin").exists(), what="缓存写盘")

        # 停掉两端与服务器；用黑洞 UDP 端口占住服务器端口（不回 ICMP）
        rt_a.stop()
        rt_b.stop()
        svc.stop()
        hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        hole.bind(("127.0.0.1", port))

        # 冷启动：只靠加密缓存探测 peer，不依赖服务器
        rt_a2, recv_a2 = make_runtime(cfg_a, paths_a)
        rt_b2, recv_b2 = make_runtime(cfg_b, paths_b)
        try:
            rt_a2.start()
            rt_b2.start()
            assert rt_a2.status()["joined"] is False            # 还没 JOIN 到服务器
            wait_for(lambda: direct_connected(rt_a2, rt_b2.node_id, rt_b2.node_id)
                     and direct_connected(rt_b2, rt_a2.node_id, rt_a2.node_id),
                     timeout=8.0, what="缓存冷启动直连")
            assert rt_a2.status()["virtual_ip"] == "10.66.0.1"
            payload2 = b"\x45cache-only"
            assert rt_a2.send_payload(rt_b2.node_id, mp.PROTO_IPV4, payload2)
            wait_for(lambda: recv_b2, what="冷启动后 B 收到载荷")
            assert recv_b2[0] == (rt_a2.node_id, payload2)
            # 再回到服务器可达时也不会坏：停止即可
        finally:
            rt_a2.stop()
            rt_b2.stop()
    finally:
        rt_a.stop()
        rt_b.stop()
        svc.stop()
        if hole is not None:
            hole.close()


def test_relay_fallback_then_upgrade_back_to_direct(server, tmp_path):
    svc, cfg, spaths, room_key, port = start_mesh(server, relay_kbps=64)
    key_file = server.home / "mesh-room.key"
    cfg_a, paths_a = make_client(tmp_path, "a", port=port, key_file=key_file, vip="10.66.0.1")
    cfg_b, paths_b = make_client(tmp_path, "b", port=port, key_file=key_file)
    rt_a, recv_a = make_runtime(cfg_a, paths_a)
    rt_b, recv_b = make_runtime(cfg_b, paths_b)
    try:
        rt_a.start()
        rt_b.start()
        wait_for(lambda: direct_connected(rt_a, rt_b.node_id, rt_b.node_id)
                 and direct_connected(rt_b, rt_a.node_id, rt_a.node_id), what="直连建立")
        # 模拟直连被阻断（两端互相丢直连帧）
        rt_a.debug_block_direct = True
        rt_b.debug_block_direct = True
        wait_for(lambda: relay_connected(rt_a, rt_b.node_id)
                 and relay_connected(rt_b, rt_a.node_id), timeout=12.0,
                 what="掉直连后切中继")
        wait_for(lambda: svc.status()["relay_sessions"] == 2, what="服务器中继会话")
        payload = b"\x45via-relay"
        assert rt_a.send_payload(rt_b.node_id, mp.PROTO_IPV4, payload)
        wait_for(lambda: recv_b, what="经中继收到载荷")
        assert recv_b[0] == (rt_a.node_id, payload)
        assert "relay_bytes_total" in svc.status()

        # 直连恢复：中继期间的后台探测应升级回直连
        rt_a.debug_block_direct = False
        rt_b.debug_block_direct = False
        wait_for(lambda: direct_connected(rt_a, rt_b.node_id, rt_b.node_id)
                 and direct_connected(rt_b, rt_a.node_id, rt_a.node_id),
                 timeout=12.0, what="升级回直连")
        # 升级后关闭中继令牌
        wait_for(lambda: svc.status()["relay_sessions"] == 0, timeout=8.0,
                 what="中继会话关闭")
        payload2 = b"\x45direct-again"
        assert rt_a.send_payload(rt_b.node_id, mp.PROTO_IPV4, payload2)
        wait_for(lambda: len(recv_b) >= 2, what="升级后收到载荷")
        assert recv_b[-1] == (rt_a.node_id, payload2)
    finally:
        rt_a.stop()
        rt_b.stop()
        svc.stop()


def test_https_fallback_when_udp_signaling_blocked(server, tmp_path):
    sub_port = free_port()
    svc, cfg, spaths, room_key, port = start_mesh(server, sub_port=sub_port)
    sub = subscription.Server(spaths, cfg, mesh=svc)
    sub.start()
    key_file = server.home / "mesh-room.key"
    token = subscription.ensure_token(spaths)
    https_url = f"http://127.0.0.1:{sub_port}/{token}/mesh"
    # 用一个黑洞 UDP 端口替换信令端口：UDP 信令不可用，但两端之间的 UDP 直连数据仍可用
    hole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    hole.bind(("127.0.0.1", 0))
    dead_port = hole.getsockname()[1]
    cfg_a, paths_a = make_client(tmp_path, "a", port=dead_port, key_file=key_file,
                                 vip="10.66.0.1", https_fallback=https_url)
    cfg_b, paths_b = make_client(tmp_path, "b", port=dead_port, key_file=key_file,
                                 https_fallback=https_url)
    rt_a, recv_a = make_runtime(cfg_a, paths_a)
    rt_b, recv_b = make_runtime(cfg_b, paths_b)
    try:
        rt_a.start()
        rt_b.start()
        wait_for(lambda: rt_a.status().get("signaling") == "https"
                 and rt_b.status().get("signaling") == "https", timeout=8.0, what="切到 HTTPS 信令")
        wait_for(lambda: direct_connected(rt_a, rt_b.node_id, rt_b.node_id)
                 and direct_connected(rt_b, rt_a.node_id, rt_a.node_id),
                 timeout=12.0, what="经 HTTPS 信令完成直连")
        payload = b"\x45https-signaling"
        assert rt_a.send_payload(rt_b.node_id, mp.PROTO_IPV4, payload)
        wait_for(lambda: recv_b, what="收到载荷")
        assert recv_b[0] == (rt_a.node_id, payload)
    finally:
        rt_a.stop()
        rt_b.stop()
        sub.stop()
        hole.close()
        svc.stop()
